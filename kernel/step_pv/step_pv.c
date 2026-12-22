// SPDX-License-Identifier: GPL-2.0-only
/*
 * step_pv.c - Two-stage deadlock-free quiescent-point free-page bitmap
 *             exporter and post-restore entropy/clock calibrator for stepvm.
 */

#define pr_fmt(fmt) "step_pv: " fmt

#include <linux/atomic.h>
#include <linux/build_bug.h>
#include <linux/cpumask.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/gfp.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/math.h>
#include <linux/memblock.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/mutex.h>
#include <linux/random.h>
#include <linux/smp.h>
#include <linux/spinlock.h>
#include <linux/stop_machine.h>
#include <linux/string.h>
#include <linux/time64.h>
#include <linux/timekeeping.h>
#include <linux/types.h>

#include "step_pv.h"

static DEFINE_MUTEX(step_pv_lock);

static void *step_pv_shm_base;
static unsigned int step_pv_shm_order;
static u32 step_pv_shm_pfn;
static unsigned long step_pv_max_pfn;
static u32 step_pv_bitmap_bytes;
static u64 step_pv_last_gen;

struct step_pv_stop_ctx {
	atomic_t drained;
	atomic_t done;
};

/*
 * Set bits [start_pfn, end_pfn) to 1 in the byte-addressed free_pfn_bitmap.
 * Uses whole-byte memset(0xff) for high-order buddy blocks so scanning ~4 GiB
 * of order-10 blocks finishes in a few microseconds.
 */
static inline void step_pv_bitmap_set_range(u8 *bitmap,
					    unsigned long start_pfn,
					    unsigned long end_pfn)
{
	unsigned long start_byte, end_byte;
	unsigned int start_bit, end_bit;

	if (unlikely(start_pfn >= end_pfn))
		return;

	start_byte = start_pfn >> 3;
	end_byte = end_pfn >> 3;
	start_bit = start_pfn & 7UL;
	end_bit = end_pfn & 7UL;

	if (start_byte == end_byte) {
		unsigned int width = end_bit - start_bit;

		bitmap[start_byte] |= (u8)(((1U << width) - 1U) << start_bit);
		return;
	}

	if (start_bit != 0) {
		bitmap[start_byte] |= (u8)(0xffU << start_bit);
		start_byte++;
	}

	if (end_byte > start_byte)
		memset(&bitmap[start_byte], 0xff, end_byte - start_byte);

	if (end_bit != 0)
		bitmap[end_byte] |= (u8)((1U << end_bit) - 1U);
}

/*
 * Stage 2 callback executed simultaneously on every online CPU inside
 * stop_machine(..., cpu_online_mask) with local IRQs disabled.
 *
 * All online CPUs first spill their local PCP caches via non-sleeping
 * drain_local_pages(NULL) and synchronize at ctx->drained. The monarch CPU
 * then walks all populated zones' free_area buddy lists to populate the
 * dynamic max_pfn free-page bitmap and triggers KVM_EXIT_IO via outl(0x0514).
 */
static int step_pv_stop_fn(void *arg)
{
	struct step_pv_stop_ctx *ctx = arg;
	unsigned int num_cpus = num_online_cpus();
	unsigned int monarch_cpu = cpumask_first(cpu_online_mask);

	drain_local_pages(NULL);

	atomic_inc(&ctx->drained);
	while (atomic_read(&ctx->drained) < (int)num_cpus)
		cpu_relax();

	if (smp_processor_id() == monarch_cpu) {
		struct step_pv_header *hdr = step_pv_shm_base;
		u8 *bitmap = (u8 *)step_pv_shm_base + STEP_PV_BITMAP_OFFSET;
		struct zone *zone;
		u64 free_count = 0;

		memset(bitmap, 0, step_pv_bitmap_bytes);

		for_each_populated_zone(zone) {
			unsigned int order, mt;
			bool locked = spin_trylock(&zone->lock);

			for (order = 0; order < NR_PAGE_ORDERS; order++) {
				unsigned long nr_pages = 1UL << order;

				for (mt = 0; mt < MIGRATE_TYPES; mt++) {
					struct list_head *head =
						&zone->free_area[order].free_list[mt];
					struct page *page;

					list_for_each_entry(page, head, buddy_list) {
						unsigned long pfn = page_to_pfn(page);
						unsigned long end_pfn;

						if (unlikely(pfn >= step_pv_max_pfn))
							continue;

						end_pfn = min(pfn + nr_pages,
							      step_pv_max_pfn);
						step_pv_bitmap_set_range(bitmap,
									 pfn,
									 end_pfn);
						free_count += (end_pfn - pfn);
					}
				}
			}

			if (locked)
				spin_unlock(&zone->lock);
		}

		WRITE_ONCE(hdr->snap_seq, READ_ONCE(hdr->snap_seq) + 1);
		WRITE_ONCE(hdr->free_pages_count, free_count);
		wmb();

		outl(STEP_CMD_SNAPSHOT, STEP_PIO_CMD_PORT);

		smp_mb();
		atomic_set(&ctx->done, 1);
	} else {
		while (!atomic_read(&ctx->done))
			cpu_relax();
		smp_rmb();
	}

	return 0;
}

static void step_pv_post_restore_sync(struct step_pv_header *hdr)
{
	u32 flags = READ_ONCE(hdr->flags);
	u64 gen = READ_ONCE(hdr->restore_generation);

	if (!(flags & STEP_FLAG_RESTORED) && gen == step_pv_last_gen)
		return;

	rmb();
	{
		u8 seed[sizeof(hdr->fork_entropy)];
		u64 rt_sec = READ_ONCE(hdr->host_realtime_sec);
		u64 rt_nsec = READ_ONCE(hdr->host_realtime_nsec);

		memcpy(seed, (const void *)hdr->fork_entropy, sizeof(seed));
		memzero_explicit((void *)hdr->fork_entropy,
				 sizeof(hdr->fork_entropy));
		add_vmfork_randomness(seed, sizeof(seed));
		memzero_explicit(seed, sizeof(seed));

		if (rt_sec != 0) {
			struct timespec64 ts = {
				.tv_sec  = (time64_t)rt_sec,
				.tv_nsec = (long)(rt_nsec % NSEC_PER_SEC),
			};

			do_settimeofday64(&ts);
		}
	}

	WRITE_ONCE(hdr->flags, 0);
	step_pv_last_gen = gen;
	wmb();
}

static int step_pv_do_snapshot(void)
{
	struct step_pv_header *hdr = step_pv_shm_base;
	struct step_pv_stop_ctx ctx = {
		.drained = ATOMIC_INIT(0),
		.done    = ATOMIC_INIT(0),
	};
	int ret;

	/* Stage 1 (sleepable process context): pre-drain all per-CPU pageets. */
	drain_all_pages(NULL);

	/* Stage 2 (stop_machine): all online vCPUs drain local pages & export bitmap. */
	ret = stop_machine(step_pv_stop_fn, &ctx, cpu_online_mask);
	if (unlikely(ret))
		return ret;

	/* Post-restore hook (sleepable process context): reseed CRNG & sync UTC clock. */
	step_pv_post_restore_sync(hdr);
	return 0;
}

static void step_pv_write_static_header(struct step_pv_header *hdr)
{
	WRITE_ONCE(hdr->magic, STEP_PV_MAGIC);
	WRITE_ONCE(hdr->version, STEP_PV_VERSION);
	WRITE_ONCE(hdr->max_pfn, (u64)step_pv_max_pfn);
	WRITE_ONCE(hdr->bitmap_offset, STEP_PV_BITMAP_OFFSET);
	WRITE_ONCE(hdr->bitmap_bytes, step_pv_bitmap_bytes);
}

static long step_pv_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	long ret = 0;

	if (unlikely(!step_pv_shm_base))
		return -ENXIO;

	mutex_lock(&step_pv_lock);
	switch (cmd) {
	case STEP_IOC_SNAPSHOT:
		ret = step_pv_do_snapshot();
		break;
	case STEP_IOC_REINIT_REG:
		step_pv_write_static_header(step_pv_shm_base);
		wmb();
		outl(step_pv_shm_pfn, STEP_PIO_REG_PORT);
		break;
	default:
		ret = -ENOTTY;
		break;
	}
	mutex_unlock(&step_pv_lock);

	return ret;
}

static const struct file_operations step_pv_fops = {
	.owner          = THIS_MODULE,
	.unlocked_ioctl = step_pv_ioctl,
	.compat_ioctl   = compat_ptr_ioctl,
	.llseek         = noop_llseek,
};

static struct miscdevice step_pv_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "step_pv",
	.fops  = &step_pv_fops,
	.mode  = 0600,
};

static int __init step_pv_init(void)
{
	struct step_pv_header *hdr;
	phys_addr_t shm_phys;
	size_t total_bytes;
	int ret;

	BUILD_BUG_ON(sizeof(struct step_pv_header) != PAGE_SIZE);
	BUILD_BUG_ON(STEP_PV_BITMAP_OFFSET != sizeof(struct step_pv_header));

	step_pv_max_pfn = max_pfn;
	if (unlikely(step_pv_max_pfn == 0))
		return -EINVAL;

	step_pv_bitmap_bytes = (u32)DIV_ROUND_UP(step_pv_max_pfn, 8UL);
	total_bytes = sizeof(struct step_pv_header) + (size_t)step_pv_bitmap_bytes;
	step_pv_shm_order = get_order(total_bytes);

	if (unlikely(step_pv_shm_order > MAX_PAGE_ORDER)) {
		pr_err("required order %u exceeds MAX_PAGE_ORDER %u (max_pfn=0x%lx)\n",
		       step_pv_shm_order, MAX_PAGE_ORDER, step_pv_max_pfn);
		return -ENOMEM;
	}

	/* Prefer low (< 4 GiB) DMA32 RAM so shm sits cleanly in slot 0. */
	step_pv_shm_base = (void *)__get_free_pages(
		GFP_DMA32 | __GFP_ZERO | __GFP_NOWARN, step_pv_shm_order);
	if (!step_pv_shm_base) {
		step_pv_shm_base = (void *)__get_free_pages(
			GFP_KERNEL | __GFP_ZERO, step_pv_shm_order);
	}
	if (!step_pv_shm_base) {
		pr_err("failed to allocate shared region (order=%u, bytes=%zu)\n",
		       step_pv_shm_order, total_bytes);
		return -ENOMEM;
	}

	shm_phys = virt_to_phys(step_pv_shm_base);
	if (unlikely((shm_phys >> PAGE_SHIFT) > U32_MAX)) {
		pr_err("shared region PFN 0x%llx exceeds 32-bit PIO register\n",
		       (unsigned long long)(shm_phys >> PAGE_SHIFT));
		free_pages((unsigned long)step_pv_shm_base, step_pv_shm_order);
		step_pv_shm_base = NULL;
		return -ERANGE;
	}
	step_pv_shm_pfn = (u32)(shm_phys >> PAGE_SHIFT);

	hdr = step_pv_shm_base;
	step_pv_write_static_header(hdr);
	WRITE_ONCE(hdr->flags, 0);
	WRITE_ONCE(hdr->snap_seq, 0);
	WRITE_ONCE(hdr->free_pages_count, 0);
	WRITE_ONCE(hdr->restore_generation, 0);
	step_pv_last_gen = 0;
	wmb();

	ret = misc_register(&step_pv_miscdev);
	if (ret) {
		pr_err("failed to register /dev/step_pv: %d\n", ret);
		free_pages((unsigned long)step_pv_shm_base, step_pv_shm_order);
		step_pv_shm_base = NULL;
		return ret;
	}

	outl(step_pv_shm_pfn, STEP_PIO_REG_PORT);

	pr_info("initialized /dev/step_pv (shm_pfn=0x%x order=%u max_pfn=0x%lx bitmap_bytes=%u)\n",
		step_pv_shm_pfn, step_pv_shm_order,
		step_pv_max_pfn, step_pv_bitmap_bytes);
	return 0;
}
device_initcall(step_pv_init);
