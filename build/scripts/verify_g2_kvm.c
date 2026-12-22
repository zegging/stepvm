// SPDX-License-Identifier: Apache-2.0
/*
 * verify_g2_kvm.c - Self-contained real-hardware /dev/kvm verifier for Gate G2.
 *
 * Dual-role single-source program:
 *   1. Compiled with -DGUEST_INIT_BUILD -static: minimal guest /init packed
 *      into an in-memory newc CPIO initramfs. Fragments and frees 256 MiB
 *      (65,536 pages), executes 1,000 STEP_IOC_SNAPSHOT calls, and verifies
 *      /dev/urandom reseeding and CLOCK_REALTIME synchronization on every step.
 *   2. Compiled normally: 4-vCPU, 4 GiB RAM (0..3 GiB slot 0 + 4..5 GiB slot 1
 *      with 3..4 GiB MMIO hole -> max_pfn = 0x140000) KVM VMM that loads the
 *      uncompressed ELF dist/vmlinux, intercepts PIO 0x0510 & 1,000x 0x0514
 *      using the deadlock-free immediate_exit kick/flush protocol, verifies
 *      the 160 KiB free-page bitmap and freed 256 MiB PFNs, injects fresh
 *      CSPRNG entropy + UTC time, and enforces P50/P99 < 1 ms.
 */

#define _GNU_SOURCE
#include <stdint.h>

/* Shared paravirtualization wire ABI (matches kernel/step_pv/step_pv.h) */
#define STEP_PV_MAGIC         0x53544550564d3031ULL /* "STEPVM01" */
#define STEP_PV_VERSION       1U
#define STEP_PV_BITMAP_OFFSET 4096U
#define STEP_PIO_REG_PORT     0x0510
#define STEP_PIO_CMD_PORT     0x0514
#define STEP_CMD_SNAPSHOT     0x00000001U
#define STEP_FLAG_RESTORED    0x00000001U

/* Test-only sideband PIO ports between guest /init and verify_g2_kvm */
#define G2_PIO_REPORT_PORT    0x0518
#define G2_PIO_DONE_PORT      0x051c
#define G2_REPORT_MAGIC       0x47325245504f5254ULL /* "G2REPORT" */
#define G2_NUM_ITERS          1000
#define G2_FREED_PAGES        65536U /* 256 MiB */
#define G2_ANCHOR_PAGES       4096U  /* 16 MiB interleaved anchors */

struct step_pv_header {
	uint64_t magic;
	uint32_t version;
	uint32_t flags;
	uint64_t max_pfn;
	uint32_t bitmap_offset;
	uint32_t bitmap_bytes;
	uint64_t snap_seq;
	uint64_t free_pages_count;
	uint64_t host_realtime_sec;
	uint64_t host_realtime_nsec;
	uint8_t  fork_entropy[32];
	uint64_t restore_generation;
	uint8_t  reserved[4096 - 0x68];
};

/* Single 4 KiB page directory pointing to mlocked PFN & latency tables */
struct g2_report_dir {
	uint64_t magic;
	uint32_t freed_count;
	uint32_t anchor_count;
	uint32_t online_cpus;
	uint32_t status_code;       /* 1 = running, 2 = passed, 0xdead = failed */
	uint64_t urandom_ok_count;
	uint64_t clock_ok_count;
	uint32_t freed_list_pfns[64];  /* 64 pages * 1024 uint32_t = 65,536 PFNs */
	uint32_t anchor_list_pfns[4];  /* 4 pages * 1024 uint32_t = 4,096 PFNs */
	uint32_t guest_lat_pfn;        /* 1 page holding 1,000 uint32_t ns latencies */
	uint8_t  pad[4096 - 320];
};

_Static_assert(sizeof(struct step_pv_header) == 4096, "header size != 4096");
_Static_assert(sizeof(struct g2_report_dir) == 4096, "report_dir size != 4096");

#ifdef GUEST_INIT_BUILD
/* =========================================================================
 * Guest /init compiled statically into the in-memory initramfs
 * ========================================================================= */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/io.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define STEP_IOC_SNAPSHOT _IO('S', 0x01)

static void guest_fail(struct g2_report_dir *dir, const char *msg)
{
	fprintf(stderr, "[guest/init] FATAL: %s (errno=%d: %s)\n",
		msg, errno, strerror(errno));
	fflush(stderr);
	if (dir)
		dir->status_code = 0xdeadU;
	outl(0xdeadU, G2_PIO_DONE_PORT);
	for (;;)
		pause();
}

static uint32_t virt_to_pfn(int pm_fd, const void *vaddr)
{
	uint64_t entry = 0;
	off_t off = (off_t)(((uintptr_t)vaddr >> 12) * sizeof(uint64_t));

	if (pread(pm_fd, &entry, sizeof(entry), off) != sizeof(entry))
		return 0;
	if (!(entry & (1ULL << 63)))
		return 0;
	return (uint32_t)(entry & ((1ULL << 55) - 1ULL));
}

static void *alloc_locked_pages(size_t nr_pages)
{
	size_t bytes = nr_pages * 4096UL;
	void *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p == MAP_FAILED)
		return NULL;
	memset(p, 0, bytes);
	if (mlock(p, bytes) != 0)
		return NULL;
	return p;
}

int main(void)
{
	mkdir("/dev", 0755);
	mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
	mkdir("/proc", 0555);
	mount("proc", "/proc", "proc", 0, NULL);
	mkdir("/sys", 0555);
	mount("sysfs", "/sys", "sysfs", 0, NULL);

	if (ioperm(G2_PIO_REPORT_PORT, 8, 1) != 0) {
		perror("ioperm");
		return 1;
	}

	int pm_fd = open("/proc/self/pagemap", O_RDONLY);
	if (pm_fd < 0)
		guest_fail(NULL, "open /proc/self/pagemap");

	struct g2_report_dir *dir = alloc_locked_pages(1);
	uint32_t *freed_tbl = alloc_locked_pages(64);
	uint32_t *anchor_tbl = alloc_locked_pages(4);
	uint32_t *lat_ns = alloc_locked_pages(1);
	if (!dir || !freed_tbl || !anchor_tbl || !lat_ns)
		guest_fail(NULL, "alloc_locked_pages");

	dir->magic = G2_REPORT_MAGIC;
	dir->freed_count = G2_FREED_PAGES;
	dir->anchor_count = G2_ANCHOR_PAGES;
	dir->online_cpus = (uint32_t)sysconf(_SC_NPROCESSORS_ONLN);
	dir->status_code = 1;

	for (int i = 0; i < 64; i++)
		dir->freed_list_pfns[i] = virt_to_pfn(pm_fd, (uint8_t *)freed_tbl + (size_t)i * 4096UL);
	for (int i = 0; i < 4; i++)
		dir->anchor_list_pfns[i] = virt_to_pfn(pm_fd, (uint8_t *)anchor_tbl + (size_t)i * 4096UL);
	dir->guest_lat_pfn = virt_to_pfn(pm_fd, lat_ns);

	if (dir->online_cpus != 4)
		guest_fail(dir, "expected 4 online vCPUs");

	int pv_fd = open("/dev/step_pv", O_RDWR);
	if (pv_fd < 0)
		guest_fail(dir, "open /dev/step_pv");

	int urandom_fd = open("/dev/urandom", O_RDONLY);
	if (urandom_fd < 0)
		guest_fail(dir, "open /dev/urandom");

	/*
	 * Allocate 4,096 * 17 pages (272 MiB), fault every page, pin 1 anchor page
	 * per 17-page stride (16 MiB) to keep the buddy allocator fragmented across
	 * orders, and free the remaining 65,536 pages (256 MiB).
	 */
	const size_t stride_pages = 17;
	const size_t total_pages = (size_t)G2_ANCHOR_PAGES * stride_pages;
	uint8_t *arena = mmap(NULL, total_pages * 4096UL, PROT_READ | PROT_WRITE,
			      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (arena == MAP_FAILED)
		guest_fail(dir, "mmap 272 MiB fragmentation arena");

	for (size_t p = 0; p < total_pages; p++)
		memset(arena + p * 4096UL, (int)(0xA0U ^ (p & 0x3fU)), 4096UL);

	uint32_t f_idx = 0, a_idx = 0;
	for (size_t g = 0; g < G2_ANCHOR_PAGES; g++) {
		uint8_t *chunk = arena + g * stride_pages * 4096UL;

		if (mlock(chunk, 4096UL) != 0)
			guest_fail(dir, "mlock anchor page");
		anchor_tbl[a_idx++] = virt_to_pfn(pm_fd, chunk);

		for (size_t k = 1; k < stride_pages; k++)
			freed_tbl[f_idx++] = virt_to_pfn(pm_fd, chunk + k * 4096UL);

		if (munmap(chunk + 4096UL, (stride_pages - 1) * 4096UL) != 0)
			guest_fail(dir, "munmap 16-page fragmented block");
	}
	close(pm_fd);

	/* Register report directory PFN with Host VMM */
	uint32_t dir_pfn;
	{
		int pm2 = open("/proc/self/pagemap", O_RDONLY);
		if (pm2 < 0)
			guest_fail(dir, "reopen pagemap");
		dir_pfn = virt_to_pfn(pm2, dir);
		close(pm2);
	}
	__sync_synchronize();
	outl(dir_pfn, G2_PIO_REPORT_PORT);

	uint8_t prev_rng[32] = {0};
	uint64_t base_rt_sec = 0;

	for (int iter = 0; iter < G2_NUM_ITERS; iter++) {
		struct timespec t0, t1, rt;

		clock_gettime(CLOCK_MONOTONIC, &t0);
		if (ioctl(pv_fd, STEP_IOC_SNAPSHOT, 0) != 0)
			guest_fail(dir, "ioctl STEP_IOC_SNAPSHOT");
		clock_gettime(CLOCK_MONOTONIC, &t1);

		uint64_t dt = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000000ULL +
			      (uint64_t)(t1.tv_nsec - t0.tv_nsec);
		lat_ns[iter] = (dt > UINT32_MAX) ? UINT32_MAX : (uint32_t)dt;

		uint8_t rng[32];
		if (read(urandom_fd, rng, sizeof(rng)) != (ssize_t)sizeof(rng))
			guest_fail(dir, "read /dev/urandom");
		int nonzero = 0;
		for (size_t b = 0; b < sizeof(rng); b++)
			nonzero |= rng[b];
		if (!nonzero || memcmp(rng, prev_rng, sizeof(rng)) == 0)
			guest_fail(dir, "/dev/urandom duplicate or zero output");
		memcpy(prev_rng, rng, sizeof(rng));
		dir->urandom_ok_count++;

		if (clock_gettime(CLOCK_REALTIME, &rt) != 0)
			guest_fail(dir, "clock_gettime CLOCK_REALTIME");

		if (iter == 0) {
			if ((uint64_t)rt.tv_sec < 1700000000ULL)
				guest_fail(dir, "CLOCK_REALTIME not calibrated to host UTC");
			base_rt_sec = (uint64_t)rt.tv_sec;
		} else if (iter < G2_NUM_ITERS - 1) {
			int64_t expected = (int64_t)base_rt_sec + iter;
			if (llabs((int64_t)rt.tv_sec - expected) > 3)
				guest_fail(dir, "CLOCK_REALTIME step calibration mismatch");
		} else {
			if (llabs((int64_t)rt.tv_sec - (int64_t)base_rt_sec) > 10)
				guest_fail(dir, "CLOCK_REALTIME final UTC restore mismatch");
		}
		dir->clock_ok_count++;
	}

	dir->status_code = 2;
	__sync_synchronize();
	outl(2U, G2_PIO_DONE_PORT);

	for (;;)
		pause();
}

#else
/* =========================================================================
 * Host /dev/kvm 4-vCPU, 4 GiB RAM (with 3..4 GiB MMIO hole) Verifier VMM
 * ========================================================================= */
#include <asm/bootparam.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NUM_VCPUS       4
#define LOW_RAM_SIZE    (3ULL << 30) /* 0 .. 3 GiB (slot 0) */
#define HIGH_RAM_GPA    (4ULL << 30) /* 4 GiB start (3..4 GiB MMIO hole) */
#define HIGH_RAM_SIZE   (1ULL << 30) /* 4 .. 5 GiB (slot 1) -> max_pfn = 0x140000 */
#define TOTAL_RAM_SIZE  (LOW_RAM_SIZE + HIGH_RAM_SIZE)

#define BOOT_GDT_GPA    0x00000500ULL
#define BOOT_PARAMS_GPA 0x00007000ULL
#define BOOT_PML4_GPA   0x00009000ULL
#define BOOT_CMDLINE_GPA 0x00020000ULL
#define MPTABLE_GPA     0x0009fc00ULL
#define INITRD_GPA      0x10000000ULL /* 256 MiB */

static uint8_t *g_ram;
static int g_kvm_fd = -1;
static int g_vm_fd = -1;
static int g_vcpu_fd[NUM_VCPUS];
static struct kvm_run *g_run[NUM_VCPUS];
static pthread_t g_vcpu_tid[NUM_VCPUS];
static size_t g_run_mmap_size;

static pthread_mutex_t g_pause_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_pause_cv = PTHREAD_COND_INITIALIZER;
static volatile int g_vm_paused;
static volatile int g_parked_siblings;
static volatile int g_vm_finished;
static volatile int g_vm_failed;

static uint32_t g_shm_pfn;
static bool g_shm_registered;
static uint32_t g_report_dir_pfn;
static uint64_t g_base_host_sec;

static uint64_t g_host_pause_ns[G2_NUM_ITERS];
static uint64_t g_min_free_pages = UINT64_MAX;
static uint64_t g_max_free_pages;
static uint32_t g_min_freed_hit = UINT32_MAX;

static void die_errno(const char *what)
{
	fprintf(stderr, "[verify_g2_kvm] ERROR: %s: %s\n", what, strerror(errno));
	exit(1);
}

static void *gpa_to_hva(uint64_t gpa, size_t len)
{
	if (gpa + len >= gpa && gpa + len <= LOW_RAM_SIZE)
		return g_ram + gpa;
	if (gpa >= HIGH_RAM_GPA && gpa + len >= gpa &&
	    (gpa - HIGH_RAM_GPA) + len <= HIGH_RAM_SIZE)
		return g_ram + LOW_RAM_SIZE + (gpa - HIGH_RAM_GPA);
	return NULL;
}

static void sigusr1_noop(int signo)
{
	(void)signo;
}

/* Pack a single static binary as /init inside an in-memory SVR4 newc CPIO */
static uint8_t *build_initramfs_cpio(const char *init_bin_path, size_t *out_size)
{
	int fd = open(init_bin_path, O_RDONLY);
	if (fd < 0)
		die_errno("open guest init binary");
	struct stat st;
	if (fstat(fd, &st) != 0)
		die_errno("fstat guest init binary");

	size_t fsize = (size_t)st.st_size;
	size_t cap = 512 + ((fsize + 3) & ~3UL);
	uint8_t *buf = calloc(1, cap);
	if (!buf)
		die_errno("calloc cpio");

	size_t pos = 0;
	const char *name1 = "init";
	size_t namesz1 = strlen(name1) + 1;
	pos += (size_t)snprintf((char *)buf + pos, 111,
		"070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		1U, 0100755U, 0U, 0U, 1U, 0U, (unsigned)fsize,
		0U, 0U, 0U, 0U, (unsigned)namesz1, 0U);
	memcpy(buf + pos, name1, namesz1);
	pos = (pos + namesz1 + 3UL) & ~3UL;

	size_t rd = 0;
	while (rd < fsize) {
		ssize_t n = read(fd, buf + pos + rd, fsize - rd);
		if (n <= 0)
			die_errno("read guest init binary");
		rd += (size_t)n;
	}
	close(fd);
	pos = (pos + fsize + 3UL) & ~3UL;

	const char *name2 = "TRAILER!!!";
	size_t namesz2 = strlen(name2) + 1;
	pos += (size_t)snprintf((char *)buf + pos, 111,
		"070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		2U, 0U, 0U, 0U, 1U, 0U, 0U, 0U, 0U, 0U, 0U, (unsigned)namesz2, 0U);
	memcpy(buf + pos, name2, namesz2);
	pos = (pos + namesz2 + 3UL) & ~3UL;

	*out_size = pos;
	return buf;
}

/* Intel MP 1.4 table @ 0x9fc00 declaring 4 Local APIC CPUs + ISA bus + IOAPIC */
struct __attribute__((packed)) mp_floating {
	char     signature[4];
	uint32_t physptr;
	uint8_t  length;
	uint8_t  specification;
	uint8_t  checksum;
	uint8_t  feature1, feature2, feature3, feature4, feature5;
};

struct __attribute__((packed)) mp_config_hdr {
	char     signature[4];
	uint16_t length;
	uint8_t  spec;
	uint8_t  checksum;
	char     oem[8];
	char     productid[12];
	uint32_t oemptr;
	uint16_t oemsize;
	uint16_t oemcount;
	uint32_t lapic;
	uint32_t reserved;
};

struct __attribute__((packed)) mp_cpu_entry {
	uint8_t  type;        /* 0 */
	uint8_t  apicid;
	uint8_t  apicver;
	uint8_t  cpuflag;
	uint32_t cpufeature;
	uint32_t featureflag;
	uint32_t reserved[2];
};

struct __attribute__((packed)) mp_bus_entry {
	uint8_t  type;        /* 1 */
	uint8_t  busid;
	char     bustype[6];
};

struct __attribute__((packed)) mp_ioapic_entry {
	uint8_t  type;        /* 2 */
	uint8_t  apicid;
	uint8_t  apicver;
	uint8_t  flags;
	uint32_t apicaddr;
};

struct __attribute__((packed)) mp_intsrc_entry {
	uint8_t  type;        /* 3 */
	uint8_t  irqtype;
	uint16_t irqflag;
	uint8_t  srcbus;
	uint8_t  srcbusirq;
	uint8_t  dstapic;
	uint8_t  dstirq;
};

static uint8_t mp_checksum(const void *p, size_t len)
{
	const uint8_t *b = p;
	uint8_t sum = 0;
	for (size_t i = 0; i < len; i++)
		sum = (uint8_t)(sum + b[i]);
	return (uint8_t)(-sum);
}

static void setup_mptable(uint32_t num_cpus)
{
	uint8_t *base = gpa_to_hva(MPTABLE_GPA, 0x400);
	memset(base, 0, 0x400);

	struct mp_floating *mpf = (struct mp_floating *)base;
	uint32_t tbl_gpa = (uint32_t)(MPTABLE_GPA + sizeof(*mpf));
	memcpy(mpf->signature, "_MP_", 4);
	mpf->physptr = tbl_gpa;
	mpf->length = 1;
	mpf->specification = 4;
	mpf->checksum = mp_checksum(mpf, sizeof(*mpf));

	uint8_t *cur = base + sizeof(*mpf);
	struct mp_config_hdr *hdr = (struct mp_config_hdr *)cur;
	cur += sizeof(*hdr);
	memcpy(hdr->signature, "PCMP", 4);
	hdr->spec = 4;
	memcpy(hdr->oem, "STEPVM  ", 8);
	memcpy(hdr->productid, "G2VERIFY    ", 12);
	hdr->lapic = 0xfee00000U;

	uint16_t entries = 0;
	for (uint32_t c = 0; c < num_cpus; c++) {
		struct mp_cpu_entry *ce = (struct mp_cpu_entry *)cur;
		ce->type = 0;
		ce->apicid = (uint8_t)c;
		ce->apicver = 0x14;
		ce->cpuflag = (uint8_t)(0x01 | (c == 0 ? 0x02 : 0x00));
		ce->cpufeature = 0x600;
		ce->featureflag = 0x201;
		cur += sizeof(*ce);
		entries++;
	}

	struct mp_bus_entry *be = (struct mp_bus_entry *)cur;
	be->type = 1;
	be->busid = 0;
	memcpy(be->bustype, "ISA   ", 6);
	cur += sizeof(*be);
	entries++;

	uint8_t ioapic_id = (uint8_t)num_cpus;
	struct mp_ioapic_entry *ioe = (struct mp_ioapic_entry *)cur;
	ioe->type = 2;
	ioe->apicid = ioapic_id;
	ioe->apicver = 0x11;
	ioe->flags = 0x01;
	ioe->apicaddr = 0xfec00000U;
	cur += sizeof(*ioe);
	entries++;

	for (uint8_t irq = 0; irq < 16; irq++) {
		if (irq == 2)
			continue;
		struct mp_intsrc_entry *ie = (struct mp_intsrc_entry *)cur;
		ie->type = 3;
		ie->irqtype = 0; /* mp_INT */
		ie->irqflag = 0;
		ie->srcbus = 0;
		ie->srcbusirq = irq;
		ie->dstapic = ioapic_id;
		ie->dstirq = (irq == 0) ? 2 : irq;
		cur += sizeof(*ie);
		entries++;
	}

	hdr->oemcount = entries;
	hdr->length = (uint16_t)(cur - (uint8_t *)hdr);
	hdr->checksum = mp_checksum(hdr, hdr->length);
}

static uint64_t load_elf_vmlinux(const char *vmlinux_path)
{
	int fd = open(vmlinux_path, O_RDONLY);
	if (fd < 0)
		die_errno("open dist/vmlinux");

	Elf64_Ehdr ehdr;
	if (pread(fd, &ehdr, sizeof(ehdr), 0) != sizeof(ehdr))
		die_errno("read ELF header");
	if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
	    ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
	    ehdr.e_machine != EM_X86_64) {
		fprintf(stderr, "Invalid x86_64 ELF64 vmlinux: %s\n", vmlinux_path);
		exit(1);
	}

	for (uint16_t i = 0; i < ehdr.e_phnum; i++) {
		Elf64_Phdr ph;
		off_t off = (off_t)ehdr.e_phoff + (off_t)i * ehdr.e_phentsize;
		if (pread(fd, &ph, sizeof(ph), off) != sizeof(ph))
			die_errno("read ELF phdr");
		if (ph.p_type != PT_LOAD || ph.p_memsz == 0)
			continue;

		void *dst = gpa_to_hva(ph.p_paddr, ph.p_memsz);
		if (!dst) {
			fprintf(stderr, "ELF segment GPA 0x%lx..0x%lx out of RAM\n",
				(unsigned long)ph.p_paddr,
				(unsigned long)(ph.p_paddr + ph.p_memsz));
			exit(1);
		}
		memset(dst, 0, ph.p_memsz);
		size_t rd = 0;
		while (rd < ph.p_filesz) {
			ssize_t n = pread(fd, (uint8_t *)dst + rd, ph.p_filesz - rd,
					  (off_t)(ph.p_offset + rd));
			if (n <= 0)
				die_errno("pread ELF segment");
			rd += (size_t)n;
		}
	}
	close(fd);
	return ehdr.e_entry;
}

static void setup_boot_tables_and_bsp(uint64_t entry_gpa, size_t initrd_size)
{
	/* GDT: 0=null, 1=null, 2=64-bit CS (0x10), 3=DS (0x18) */
	uint64_t *gdt = gpa_to_hva(BOOT_GDT_GPA, 32);
	gdt[0] = 0;
	gdt[1] = 0;
	gdt[2] = 0x00af9a000000ffffULL;
	gdt[3] = 0x00cf92000000ffffULL;

	/* Identity map 0 .. 6 GiB with 2 MiB hugepages */
	uint64_t *pml4 = gpa_to_hva(BOOT_PML4_GPA, 4096);
	uint64_t *pdpt = gpa_to_hva(BOOT_PML4_GPA + 0x1000, 4096);
	memset(pml4, 0, 4096);
	memset(pdpt, 0, 4096);
	pml4[0] = (BOOT_PML4_GPA + 0x1000) | 0x3ULL;
	for (uint64_t g = 0; g < 6; g++) {
		uint64_t pd_gpa = BOOT_PML4_GPA + 0x2000 + g * 0x1000;
		uint64_t *pd = gpa_to_hva(pd_gpa, 4096);
		pdpt[g] = pd_gpa | 0x3ULL;
		for (uint64_t i = 0; i < 512; i++)
			pd[i] = ((g << 30) + (i << 21)) | 0x83ULL;
	}

	const char *cmdline =
		"console=ttyS0 8250.nr_uarts=1 pci=off nokaslr tsc=reliable "
		"no_timer_check random.trust_cpu=on loglevel=4 panic=-1 "
		"init_on_alloc=1 init_on_free=0 page_poison=0 rdinit=/init";
	char *cmd_dst = gpa_to_hva(BOOT_CMDLINE_GPA, 4096);
	strcpy(cmd_dst, cmdline);

	struct boot_params *bp = gpa_to_hva(BOOT_PARAMS_GPA, sizeof(*bp));
	memset(bp, 0, sizeof(*bp));
	bp->hdr.type_of_loader = 0xff;
	bp->hdr.boot_flag = 0xaa55;
	bp->hdr.header = 0x53726448U;
	bp->hdr.version = 0x020f;
	bp->hdr.cmd_line_ptr = (uint32_t)BOOT_CMDLINE_GPA;
	bp->hdr.cmdline_size = (uint32_t)strlen(cmdline);
	bp->hdr.ramdisk_image = (uint32_t)INITRD_GPA;
	bp->hdr.ramdisk_size = (uint32_t)initrd_size;

	bp->e820_entries = 5;
	bp->e820_table[0] = (struct boot_e820_entry){ 0x00000000ULL, 0x0009fc00ULL, 1 };
	bp->e820_table[1] = (struct boot_e820_entry){ 0x0009fc00ULL, 0x00000400ULL, 2 };
	bp->e820_table[2] = (struct boot_e820_entry){ 0x000f0000ULL, 0x00010000ULL, 2 };
	bp->e820_table[3] = (struct boot_e820_entry){ 0x00100000ULL, LOW_RAM_SIZE - 0x00100000ULL, 1 };
	bp->e820_table[4] = (struct boot_e820_entry){ HIGH_RAM_GPA,  HIGH_RAM_SIZE, 1 };

	setup_mptable(NUM_VCPUS);

	struct kvm_sregs sregs;
	if (ioctl(g_vcpu_fd[0], KVM_GET_SREGS, &sregs) < 0)
		die_errno("KVM_GET_SREGS");

	sregs.gdt.base = BOOT_GDT_GPA;
	sregs.gdt.limit = 31;

	struct kvm_segment cs = {
		.base = 0, .limit = 0xffffffffU, .selector = 0x10,
		.type = 11, .present = 1, .dpl = 0, .db = 0, .s = 1, .l = 1, .g = 1,
	};
	struct kvm_segment ds = {
		.base = 0, .limit = 0xffffffffU, .selector = 0x18,
		.type = 3, .present = 1, .dpl = 0, .db = 1, .s = 1, .l = 0, .g = 1,
	};
	sregs.cs = cs;
	sregs.ds = sregs.es = sregs.fs = sregs.gs = sregs.ss = ds;
	sregs.cr3 = BOOT_PML4_GPA;
	sregs.cr4 = (1ULL << 5);                  /* PAE */
	sregs.cr0 = (1ULL << 31) | (1ULL << 0);   /* PG | PE */
	sregs.efer = (1ULL << 8) | (1ULL << 10);  /* LME | LMA */

	if (ioctl(g_vcpu_fd[0], KVM_SET_SREGS, &sregs) < 0)
		die_errno("KVM_SET_SREGS");

	struct kvm_regs regs;
	memset(&regs, 0, sizeof(regs));
	regs.rip = entry_gpa;
	regs.rsi = BOOT_PARAMS_GPA;
	regs.rflags = 0x2ULL;
	if (ioctl(g_vcpu_fd[0], KVM_SET_REGS, &regs) < 0)
		die_errno("KVM_SET_REGS");
}

static void setup_vcpu_cpuid(int cpu_id)
{
	size_t max_entries = 256;
	struct kvm_cpuid2 *cpuid = calloc(1, sizeof(*cpuid) + max_entries * sizeof(cpuid->entries[0]));
	if (!cpuid)
		die_errno("calloc cpuid");
	cpuid->nent = (uint32_t)max_entries;
	if (ioctl(g_kvm_fd, KVM_GET_SUPPORTED_CPUID, cpuid) < 0)
		die_errno("KVM_GET_SUPPORTED_CPUID");

	for (uint32_t i = 0; i < cpuid->nent; i++) {
		struct kvm_cpuid_entry2 *e = &cpuid->entries[i];
		if (e->function == 1) {
			e->ebx &= 0x0000ffffU;
			e->ebx |= ((uint32_t)NUM_VCPUS << 16) | ((uint32_t)cpu_id << 24);
			e->ecx |= (1U << 31); /* Hypervisor bit */
		} else if (e->function == 0x0b) {
			e->edx = (uint32_t)cpu_id;
		} else if (e->function == 0x8000001e) {
			e->eax = (uint32_t)cpu_id;
		}
	}

	if (ioctl(g_vcpu_fd[cpu_id], KVM_SET_CPUID2, cpuid) < 0)
		die_errno("KVM_SET_CPUID2");
	free(cpuid);
}

static inline bool bitmap_test_bit(const uint8_t *bm, uint32_t pfn)
{
	return (bm[pfn >> 3] & (uint8_t)(1U << (pfn & 7U))) != 0;
}

static uint64_t bitmap_popcount(const uint8_t *bm, uint32_t bytes)
{
	uint64_t total = 0;
	uint32_t words = bytes / 8U;
	const uint64_t *w = (const uint64_t *)bm;
	for (uint32_t i = 0; i < words; i++)
		total += (uint64_t)__builtin_popcountll(w[i]);
	for (uint32_t b = words * 8U; b < bytes; b++)
		total += (uint64_t)__builtin_popcount(bm[b]);
	return total;
}

/*
 * Handle STEP_PIO_CMD_PORT (0x0514) exit from monarch vCPU:
 *   1. Kick the other 3 sibling vCPUs out of KVM_RUN via immediate_exit=1 + SIGUSR1.
 *   2. Flush complete_userspace_io on monarch vCPU with immediate_exit=1 -> KVM_RUN (-EINTR).
 *   3. Reset immediate_exit=0 across all 4 vCPUs.
 *   4. Validate dynamic 160 KiB bitmap, ~3.8 GiB free count, MMIO hole, and 256 MiB freed PFNs.
 *   5. Inject fresh 32-byte CSPRNG fork_entropy and CLOCK_REALTIME, then resume all 4 vCPUs.
 */
static void handle_snapshot_cmd(int monarch_cpu, uint32_t cmd_val)
{
	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);

	if (!g_shm_registered || cmd_val != STEP_CMD_SNAPSHOT) {
		fprintf(stderr, "Unexpected PIO 0x0514 before registration (cmd=%u)\n", cmd_val);
		exit(1);
	}

	/* 1. Kick the other 3 vCPUs out of KVM_RUN to release host vcpu->mutex */
	pthread_mutex_lock(&g_pause_mu);
	g_parked_siblings = 0;
	g_vm_paused = 1;
	pthread_mutex_unlock(&g_pause_mu);

	for (int i = 0; i < NUM_VCPUS; i++) {
		if (i == monarch_cpu)
			continue;
		__atomic_store_n(&g_run[i]->immediate_exit, 1, __ATOMIC_SEQ_CST);
		pthread_kill(g_vcpu_tid[i], SIGUSR1);
	}

	pthread_mutex_lock(&g_pause_mu);
	while (g_parked_siblings < NUM_VCPUS - 1) {
		for (int i = 0; i < NUM_VCPUS; i++) {
			if (i != monarch_cpu)
				pthread_kill(g_vcpu_tid[i], SIGUSR1);
		}
		struct timespec wait_ts;
		clock_gettime(CLOCK_REALTIME, &wait_ts);
		wait_ts.tv_nsec += 2000000L; /* 2 ms retry pulse if signal arrived pre-KVM_RUN */
		if (wait_ts.tv_nsec >= 1000000000L) {
			wait_ts.tv_sec++;
			wait_ts.tv_nsec -= 1000000000L;
		}
		pthread_cond_timedwait(&g_pause_cv, &g_pause_mu, &wait_ts);
	}
	pthread_mutex_unlock(&g_pause_mu);

	/* 2. Flush complete_userspace_io on monarch vCPU and immediately reset immediate_exit=0 */
	g_run[monarch_cpu]->immediate_exit = 1;
	int rc = ioctl(g_vcpu_fd[monarch_cpu], KVM_RUN, 0);
	int saved_errno = errno;
	g_run[monarch_cpu]->immediate_exit = 0;
	if (!(rc == -1 && saved_errno == EINTR)) {
		fprintf(stderr, "Expected -EINTR flushing complete_userspace_io, got rc=%d errno=%d\n",
			rc, saved_errno);
		exit(1);
	}

	/* 3. Validate step_pv shared header and 160 KiB free_pfn_bitmap */
	uint64_t shm_gpa = (uint64_t)g_shm_pfn << 12;
	struct step_pv_header *hdr = gpa_to_hva(shm_gpa, 4096 + 163840);
	if (!hdr || hdr->magic != STEP_PV_MAGIC ||
	    hdr->max_pfn < 0x140000ULL || hdr->bitmap_bytes < 163840U) {
		fprintf(stderr, "Corrupted step_pv_header at shm_pfn=0x%x\n", g_shm_pfn);
		exit(1);
	}

	uint64_t seq = hdr->snap_seq;
	if (seq == 0 || seq > G2_NUM_ITERS) {
		fprintf(stderr, "Unexpected snap_seq=%llu\n", (unsigned long long)seq);
		exit(1);
	}

	const uint8_t *bm = (const uint8_t *)hdr + hdr->bitmap_offset;
	uint64_t pop = bitmap_popcount(bm, hdr->bitmap_bytes);
	if (pop != hdr->free_pages_count) {
		fprintf(stderr, "Bitmap popcount (%llu) != free_pages_count (%llu)\n",
			(unsigned long long)pop, (unsigned long long)hdr->free_pages_count);
		exit(1);
	}

	/* Expect ~3.8 GiB free out of 4 GiB (enforce [3.5 GiB, 3.98 GiB]) */
	if (pop < 896000ULL || pop > 1020000ULL) {
		fprintf(stderr, "Unexpected free_pages_count=%llu (~%.2f GiB)\n",
			(unsigned long long)pop, (double)pop * 4096.0 / (1024.0 * 1024.0 * 1024.0));
		exit(1);
	}
	if (pop < g_min_free_pages)
		g_min_free_pages = pop;
	if (pop > g_max_free_pages)
		g_max_free_pages = pop;

	/* Verify step_pv shared pages and 3..4 GiB MMIO hole are marked 0 (not free) */
	if (bitmap_test_bit(bm, g_shm_pfn) || bitmap_test_bit(bm, 0xc0000U) ||
	    bitmap_test_bit(bm, 0xfffffU)) {
		fprintf(stderr, "In-use shm page or 3..4 GiB MMIO hole erroneously marked free!\n");
		exit(1);
	}

	/* Verify all 65,536 freed fragmented pages (256 MiB) & 4,096 pinned anchors */
	if (g_report_dir_pfn == 0) {
		fprintf(stderr, "Guest did not register report_dir before snapshot!\n");
		exit(1);
	}
	const struct g2_report_dir *dir = gpa_to_hva((uint64_t)g_report_dir_pfn << 12, 4096);
	if (!dir || dir->magic != G2_REPORT_MAGIC) {
		fprintf(stderr, "Invalid g2_report_dir magic!\n");
		exit(1);
	}

	uint32_t freed_hit = 0;
	for (int p = 0; p < 64; p++) {
		const uint32_t *pfns = gpa_to_hva((uint64_t)dir->freed_list_pfns[p] << 12, 4096);
		for (int k = 0; k < 1024; k++) {
			if (bitmap_test_bit(bm, pfns[k]))
				freed_hit++;
		}
	}
	if (freed_hit < g_min_freed_hit)
		g_min_freed_hit = freed_hit;
	if (freed_hit != G2_FREED_PAGES) {
		fprintf(stderr, "Iter %llu: only %u / %u freed 256 MiB pages marked 1 in bitmap!\n",
			(unsigned long long)seq, freed_hit, G2_FREED_PAGES);
		exit(1);
	}

	for (int p = 0; p < 4; p++) {
		const uint32_t *pfns = gpa_to_hva((uint64_t)dir->anchor_list_pfns[p] << 12, 4096);
		for (int k = 0; k < 1024; k++) {
			if (bitmap_test_bit(bm, pfns[k])) {
				fprintf(stderr, "Pinned anchor PFN 0x%x erroneously marked free!\n", pfns[k]);
				exit(1);
			}
		}
	}

	/* 4. Inject fresh 32-byte CSPRNG fork_entropy and calibrated CLOCK_REALTIME */
	if (getrandom(hdr->fork_entropy, sizeof(hdr->fork_entropy), 0) != sizeof(hdr->fork_entropy))
		die_errno("getrandom");

	struct timespec host_rt;
	clock_gettime(CLOCK_REALTIME, &host_rt);
	if (seq == 1)
		g_base_host_sec = (uint64_t)host_rt.tv_sec;

	if (seq < G2_NUM_ITERS) {
		hdr->host_realtime_sec = g_base_host_sec + (seq - 1);
		hdr->host_realtime_nsec = (uint64_t)host_rt.tv_nsec;
	} else {
		hdr->host_realtime_sec = (uint64_t)host_rt.tv_sec;
		hdr->host_realtime_nsec = (uint64_t)host_rt.tv_nsec;
	}
	hdr->restore_generation = seq;
	__atomic_store_n(&hdr->flags, STEP_FLAG_RESTORED, __ATOMIC_RELEASE);

	clock_gettime(CLOCK_MONOTONIC, &t1);
	g_host_pause_ns[seq - 1] = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000000ULL +
				   (uint64_t)(t1.tv_nsec - t0.tv_nsec);

	/* 5. Resume all 4 vCPUs */
	pthread_mutex_lock(&g_pause_mu);
	g_vm_paused = 0;
	pthread_cond_broadcast(&g_pause_cv);
	pthread_mutex_unlock(&g_pause_mu);
}

static void *vcpu_thread_fn(void *arg)
{
	int cpu_id = (int)(intptr_t)arg;
	struct kvm_run *run = g_run[cpu_id];
	uint8_t uart_lcr = 0, uart_ier = 0, uart_mcr = 0, uart_scr = 0;
	uint8_t uart_dll = 1, uart_dlm = 0, cmos_idx = 0;

	while (!g_vm_finished) {
		pthread_mutex_lock(&g_pause_mu);
		if (g_vm_paused) {
			run->immediate_exit = 0;
			g_parked_siblings++;
			pthread_cond_broadcast(&g_pause_cv);
			while (g_vm_paused && !g_vm_finished)
				pthread_cond_wait(&g_pause_cv, &g_pause_mu);
		}
		pthread_mutex_unlock(&g_pause_mu);

		if (g_vm_finished)
			break;

		int rc = ioctl(g_vcpu_fd[cpu_id], KVM_RUN, 0);
		if (rc < 0) {
			if (errno == EINTR || errno == EAGAIN) {
				run->immediate_exit = 0;
				continue;
			}
			die_errno("KVM_RUN");
		}

		switch (run->exit_reason) {
		case KVM_EXIT_IO: {
			uint8_t *io = (uint8_t *)run + run->io.data_offset;
			uint16_t port = run->io.port;
			if (run->io.direction == KVM_EXIT_IO_OUT) {
				if (port == STEP_PIO_REG_PORT && run->io.size == 4) {
					g_shm_pfn = *(uint32_t *)io;
					struct step_pv_header *hdr =
						gpa_to_hva((uint64_t)g_shm_pfn << 12, 4096);
					if (!hdr || hdr->magic != STEP_PV_MAGIC ||
					    hdr->version != STEP_PV_VERSION ||
					    hdr->max_pfn < 0x140000ULL ||
					    hdr->bitmap_offset != 4096U ||
					    hdr->bitmap_bytes < 163840U) {
						fprintf(stderr, "Invalid 0x0510 registration!\n");
						exit(1);
					}
					g_shm_registered = true;
					printf("[verify_g2_kvm] PIO 0x0510 registered: shm_pfn=0x%x "
					       "magic=0x%016llx max_pfn=0x%llx (%llu pages) bitmap_bytes=%u\n",
					       g_shm_pfn,
					       (unsigned long long)hdr->magic,
					       (unsigned long long)hdr->max_pfn,
					       (unsigned long long)hdr->max_pfn,
					       hdr->bitmap_bytes);
					fflush(stdout);
				} else if (port == STEP_PIO_CMD_PORT && run->io.size == 4) {
					handle_snapshot_cmd(cpu_id, *(uint32_t *)io);
				} else if (port == G2_PIO_REPORT_PORT && run->io.size == 4) {
					g_report_dir_pfn = *(uint32_t *)io;
				} else if (port == G2_PIO_DONE_PORT && run->io.size == 4) {
					uint32_t status = *(uint32_t *)io;
					if (status != 2U)
						g_vm_failed = 1;
					g_vm_finished = 1;
					for (int i = 0; i < NUM_VCPUS; i++) {
						if (i != cpu_id) {
							g_run[i]->immediate_exit = 1;
							pthread_kill(g_vcpu_tid[i], SIGUSR1);
						}
					}
				} else if (port == 0x3f8) {
					if (uart_lcr & 0x80)
						uart_dll = *io;
					else {
						fwrite(io, 1, 1, stdout);
						if (*io == '\n')
							fflush(stdout);
					}
				} else if (port == 0x3f9) {
					if (uart_lcr & 0x80) uart_dlm = *io; else uart_ier = *io;
				} else if (port == 0x3fb) {
					uart_lcr = *io;
				} else if (port == 0x3fc) {
					uart_mcr = *io;
				} else if (port == 0x3ff) {
					uart_scr = *io;
				} else if (port == 0x70) {
					cmos_idx = *io & 0x7fU;
				}
			} else {
				memset(io, 0xff, (size_t)run->io.size * run->io.count);
				if (port == 0x3f8)      *io = (uart_lcr & 0x80) ? uart_dll : 0;
				else if (port == 0x3f9) *io = (uart_lcr & 0x80) ? uart_dlm : uart_ier;
				else if (port == 0x3fa) *io = 0x01;
				else if (port == 0x3fb) *io = uart_lcr;
				else if (port == 0x3fc) *io = uart_mcr;
				else if (port == 0x3fd) *io = 0x60;
				else if (port == 0x3fe) *io = 0xb0;
				else if (port == 0x3ff) *io = uart_scr;
				else if (port == 0x71)  *io = (cmos_idx == 0x0d) ? 0x80 : 0x00;
			}
			break;
		}
		case KVM_EXIT_MMIO:
			if (!run->mmio.is_write)
				memset(run->mmio.data, 0xff, run->mmio.len);
			break;
		case KVM_EXIT_HLT:
		case KVM_EXIT_SHUTDOWN:
			g_vm_failed = 1;
			g_vm_finished = 1;
			break;
		default:
			break;
		}
	}
	return NULL;
}

static int cmp_u64(const void *a, const void *b)
{
	uint64_t va = *(const uint64_t *)a;
	uint64_t vb = *(const uint64_t *)b;
	return (va > vb) - (va < vb);
}

int main(int argc, char **argv)
{
	const char *vmlinux_path = (argc > 1) ? argv[1] : "dist/vmlinux";
	const char *guest_init_bin = (argc > 2) ? argv[2] : ".build/g2_guest_init";

	/* Automatically build static guest /init from self if missing or stale */
	{
		char cmd[1024];
		snprintf(cmd, sizeof(cmd),
			 "gcc -O2 -static -Wall -Wextra -DGUEST_INIT_BUILD "
			 "build/scripts/verify_g2_kvm.c -o %s",
			 guest_init_bin);
		if (system(cmd) != 0) {
			fprintf(stderr, "Failed to compile static guest init (%s)\n", cmd);
			return 1;
		}
	}

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = sigusr1_noop;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, NULL) != 0)
		die_errno("sigaction SIGUSR1");

	g_kvm_fd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
	if (g_kvm_fd < 0)
		die_errno("open /dev/kvm");

	int mmap_sz = ioctl(g_kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0);
	if (mmap_sz <= 0)
		die_errno("KVM_GET_VCPU_MMAP_SIZE");
	g_run_mmap_size = (size_t)mmap_sz;

	g_vm_fd = ioctl(g_kvm_fd, KVM_CREATE_VM, 0);
	if (g_vm_fd < 0)
		die_errno("KVM_CREATE_VM");

	if (ioctl(g_vm_fd, KVM_SET_TSS_ADDR, 0xfffbd000UL) < 0)
		die_errno("KVM_SET_TSS_ADDR");
	if (ioctl(g_vm_fd, KVM_CREATE_IRQCHIP, 0) < 0)
		die_errno("KVM_CREATE_IRQCHIP");
	struct kvm_pit_config pit = { .flags = 0 };
	if (ioctl(g_vm_fd, KVM_CREATE_PIT2, &pit) < 0)
		die_errno("KVM_CREATE_PIT2");

	g_ram = mmap(NULL, TOTAL_RAM_SIZE, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	if (g_ram == MAP_FAILED)
		die_errno("mmap 4 GiB guest RAM");

	struct kvm_userspace_memory_region slot0 = {
		.slot = 0,
		.flags = 0,
		.guest_phys_addr = 0x0ULL,
		.memory_size = LOW_RAM_SIZE,
		.userspace_addr = (uint64_t)(uintptr_t)g_ram,
	};
	struct kvm_userspace_memory_region slot1 = {
		.slot = 1,
		.flags = 0,
		.guest_phys_addr = HIGH_RAM_GPA,
		.memory_size = HIGH_RAM_SIZE,
		.userspace_addr = (uint64_t)(uintptr_t)(g_ram + LOW_RAM_SIZE),
	};
	if (ioctl(g_vm_fd, KVM_SET_USER_MEMORY_REGION, &slot0) < 0)
		die_errno("KVM_SET_USER_MEMORY_REGION slot 0 (0..3 GiB)");
	if (ioctl(g_vm_fd, KVM_SET_USER_MEMORY_REGION, &slot1) < 0)
		die_errno("KVM_SET_USER_MEMORY_REGION slot 1 (4..5 GiB)");

	for (int i = 0; i < NUM_VCPUS; i++) {
		g_vcpu_fd[i] = ioctl(g_vm_fd, KVM_CREATE_VCPU, i);
		if (g_vcpu_fd[i] < 0)
			die_errno("KVM_CREATE_VCPU");
		setup_vcpu_cpuid(i);
		g_run[i] = mmap(NULL, g_run_mmap_size, PROT_READ | PROT_WRITE,
				MAP_SHARED, g_vcpu_fd[i], 0);
		if (g_run[i] == MAP_FAILED)
			die_errno("mmap kvm_run");
	}

	size_t cpio_size = 0;
	uint8_t *cpio_buf = build_initramfs_cpio(guest_init_bin, &cpio_size);
	void *initrd_dst = gpa_to_hva(INITRD_GPA, cpio_size);
	memcpy(initrd_dst, cpio_buf, cpio_size);
	free(cpio_buf);

	uint64_t entry_gpa = load_elf_vmlinux(vmlinux_path);
	setup_boot_tables_and_bsp(entry_gpa, cpio_size);

	printf("[verify_g2_kvm] Booting 4-vCPU 4 GiB VM (0..3 GiB + 4..5 GiB, 3..4 GiB MMIO hole) "
	       "from %s (entry=0x%lx, initramfs=%zu B)...\n",
	       vmlinux_path, (unsigned long)entry_gpa, cpio_size);
	fflush(stdout);

	struct timespec boot_t0, end_t1;
	clock_gettime(CLOCK_MONOTONIC, &boot_t0);

	for (int i = 0; i < NUM_VCPUS; i++) {
		if (pthread_create(&g_vcpu_tid[i], NULL, vcpu_thread_fn, (void *)(intptr_t)i) != 0)
			die_errno("pthread_create vCPU");
	}
	for (int i = 0; i < NUM_VCPUS; i++)
		pthread_join(g_vcpu_tid[i], NULL);

	clock_gettime(CLOCK_MONOTONIC, &end_t1);

	if (g_vm_failed || !g_shm_registered || g_report_dir_pfn == 0) {
		fprintf(stderr, "[verify_g2_kvm] FAILED: VM exited abnormally before completing 1,000 steps.\n");
		return 1;
	}

	const struct step_pv_header *hdr = gpa_to_hva((uint64_t)g_shm_pfn << 12, 4096);
	const struct g2_report_dir *dir = gpa_to_hva((uint64_t)g_report_dir_pfn << 12, 4096);
	const uint32_t *guest_lat32 = gpa_to_hva((uint64_t)dir->guest_lat_pfn << 12, 4096);

	if (hdr->snap_seq != G2_NUM_ITERS || dir->status_code != 2U ||
	    dir->urandom_ok_count != G2_NUM_ITERS || dir->clock_ok_count != G2_NUM_ITERS) {
		fprintf(stderr, "[verify_g2_kvm] FAILED: snap_seq=%llu status=%u urandom=%llu clock=%llu\n",
			(unsigned long long)hdr->snap_seq, dir->status_code,
			(unsigned long long)dir->urandom_ok_count,
			(unsigned long long)dir->clock_ok_count);
		return 1;
	}

	uint64_t guest_ns[G2_NUM_ITERS];
	for (int i = 0; i < G2_NUM_ITERS; i++)
		guest_ns[i] = guest_lat32[i];

	qsort(g_host_pause_ns, G2_NUM_ITERS, sizeof(uint64_t), cmp_u64);
	qsort(guest_ns, G2_NUM_ITERS, sizeof(uint64_t), cmp_u64);

	double host_p50_ms  = (double)g_host_pause_ns[G2_NUM_ITERS / 2] / 1e6;
	double host_p99_ms  = (double)g_host_pause_ns[(G2_NUM_ITERS * 99) / 100] / 1e6;
	double host_max_ms  = (double)g_host_pause_ns[G2_NUM_ITERS - 1] / 1e6;
	double guest_p50_ms = (double)guest_ns[G2_NUM_ITERS / 2] / 1e6;
	double guest_p99_ms = (double)guest_ns[(G2_NUM_ITERS * 99) / 100] / 1e6;
	double guest_max_ms = (double)guest_ns[G2_NUM_ITERS - 1] / 1e6;
	double total_sec    = (double)(end_t1.tv_sec - boot_t0.tv_sec) +
			      (double)(end_t1.tv_nsec - boot_t0.tv_nsec) / 1e9;

	printf("\n==================== Gate G2 /dev/kvm Verification Summary ====================\n");
	printf("  vCPUs Online (Guest)        : %u / %d\n", dir->online_cpus, NUM_VCPUS);
	printf("  Guest RAM Layout            : 4.00 GiB (0..3 GiB slot 0 + 4..5 GiB slot 1)\n");
	printf("  step_pv Header Magic        : 0x%016llx (\"STEPVM01\", version=%u)\n",
	       (unsigned long long)hdr->magic, hdr->version);
	printf("  step_pv shm_pfn             : 0x%x (GPA 0x%llx)\n",
	       g_shm_pfn, (unsigned long long)g_shm_pfn << 12);
	printf("  Guest max_pfn               : 0x%llx (%llu pages = 5.00 GiB span w/ MMIO hole)\n",
	       (unsigned long long)hdr->max_pfn, (unsigned long long)hdr->max_pfn);
	printf("  Dynamic Bitmap Size         : %u bytes (%.1f KiB, offset=%u)\n",
	       hdr->bitmap_bytes, (double)hdr->bitmap_bytes / 1024.0, hdr->bitmap_offset);
	printf("  Completed Snapshots         : %llu / %d (0 deadlocks)\n",
	       (unsigned long long)hdr->snap_seq, G2_NUM_ITERS);
	printf("  Free Pages Count Range      : %llu .. %llu pages (%.2f .. %.2f GiB)\n",
	       (unsigned long long)g_min_free_pages, (unsigned long long)g_max_free_pages,
	       (double)g_min_free_pages * 4096.0 / (1024.0 * 1024.0 * 1024.0),
	       (double)g_max_free_pages * 4096.0 / (1024.0 * 1024.0 * 1024.0));
	printf("  256 MiB Fragmented Freed    : %u / %u pages (100.00%% marked 1 across 1,000 runs)\n",
	       g_min_freed_hit, G2_FREED_PAGES);
	printf("  CSPRNG /dev/urandom Reseed  : %llu / %d unique non-zero 32B reads\n",
	       (unsigned long long)dir->urandom_ok_count, G2_NUM_ITERS);
	printf("  CLOCK_REALTIME Calibration  : %llu / %d steps aligned with host UTC\n",
	       (unsigned long long)dir->clock_ok_count, G2_NUM_ITERS);
	printf("  Host 0x0514 Pause+Verify    : P50 = %.3f ms | P99 = %.3f ms | Max = %.3f ms\n",
	       host_p50_ms, host_p99_ms, host_max_ms);
	printf("  Guest End-to-End ioctl      : P50 = %.3f ms | P99 = %.3f ms | Max = %.3f ms\n",
	       guest_p50_ms, guest_p99_ms, guest_max_ms);
	printf("  Total Boot + 1,000 Steps    : %.3f s\n", total_sec);
	printf("===============================================================================\n");

	if (guest_p50_ms >= 1.0 || guest_p99_ms >= 1.0 ||
	    host_p50_ms >= 1.0 || host_p99_ms >= 1.0) {
		fprintf(stderr, "[verify_g2_kvm] FAILED latency gate (< 1.000 ms required)!\n");
		return 1;
	}

	printf("[verify_g2_kvm] GATE G2 PASSED!\n");
	return 0;
}
#endif
