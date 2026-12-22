//! `step-fuzz`: Gate `G3` real-hardware `/dev/kvm` 1,000-iteration differential rollback
//! `SHA-256` verification fuzzer (`500` `--fs-mode=block` + `500` `--fs-mode=dax`, plus
//! `PUT /stepvm/load_state` zero-copy `SharedMemfdPool` verification).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use step_store::StepStore;
use tempfile::TempDir;

const GUEST_VSOCK_PORT: u32 = 50000;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "step-fuzz",
    version,
    about = "Real-hardware /dev/kvm differential rollback SHA-256 fuzzer for stepvm"
)]
struct Args {
    /// Path to compiled firecracker-stepvm binary.
    #[arg(long, default_value = "dist/firecracker-stepvm")]
    firecracker: PathBuf,

    /// Path to uncompressed guest vmlinux (Linux 7.0 + built-in step_pv).
    #[arg(long, default_value = "dist/vmlinux")]
    kernel: PathBuf,

    /// Number of random step/checkout operations per filesystem mode (500 x 2 = 1,000 total).
    #[arg(long, default_value_t = 500)]
    ops_per_mode: usize,

    /// Modes to test: "both", "block", or "dax".
    #[arg(long, default_value = "both")]
    mode: String,

    /// Guest vCPU count.
    #[arg(long, default_value_t = 2)]
    vcpus: u8,

    /// Guest RAM size in MiB.
    #[arg(long, default_value_t = 256)]
    mem_mib: u64,

    /// Deterministic PRNG seed.
    #[arg(long, default_value_t = 0x5354_4550_4655_5a5a)]
    seed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GuestOracleDigest {
    pid: u32,
    bss_zero_ok: bool,
    alloc_zero_ok: bool,
    seq: u64,
    heap_sha256: String,
    shm_sha256: String,
    fs_tree_sha256: String,
}

#[derive(Debug, Clone)]
struct ModeMetrics {
    fs_mode: String,
    total_ops: usize,
    step_ops: usize,
    checkout_ops: usize,
    resident_pid: u32,
    pause_ms_samples: Vec<f64>,
    checkout_ms_samples: Vec<f64>,
    baseline_saved_bytes: u64,
    step_saved_bytes: u64,
    total_unbound_pages: u64,
    total_restored_bytes: u64,
    total_zeroed_pages: usize,
    load_state_verified: bool,
    store_states_verified: usize,
    oracle_table_sha256: String,
}

struct Xorshift64 {
    state: u64,
}

impl Xorshift64 {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn next_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

struct RunningVm {
    child: Child,
    api_sock: PathBuf,
    vsock_uds: PathBuf,
}

impl Drop for RunningVm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.api_sock);
        let _ = fs::remove_file(&self.vsock_uds);
    }
}

const FUZZ_GUEST_C_SRC: &str = r#"
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/ioctl.h>
#include <linux/reboot.h>
#include <linux/vm_sockets.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define STEP_IOC_MAGIC    'S'
#define STEP_IOC_SNAPSHOT _IO(STEP_IOC_MAGIC, 0x01)

#ifndef FIFREEZE
#define FIFREEZE _IOWR('X', 119, int)
#define FITHAW   _IOWR('X', 120, int)
#endif

#define VSOCK_PORT        50000U
#define HEAP_BYTES        (32UL * 1024UL * 1024UL)
#define HEAP_PAGES        (HEAP_BYTES / 4096UL)
#define TRASH_BYTES       (64UL * 1024UL * 1024UL)
#define DYN_HOLD_BYTES    (4UL * 1024UL * 1024UL)
#define BSS_CANARY_BYTES  (64UL * 1024UL)
#define ALLOC_CHECK_BYTES (256UL * 1024UL)
#define NUM_WORK_SLOTS    16

/* 64 KiB .bss all-zero canary: never written, verified all-zero on every step & checkout! */
static uint8_t g_bss_zero_canary[BSS_CANARY_BYTES];

/* --- Compact FIPS 180-4 SHA-256 implementation --- */
typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t buffer[64];
} sha256_ctx_t;

static const uint32_t K256[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(sha256_ctx_t *ctx, const uint8_t data[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)data[i * 4] << 24)
             | ((uint32_t)data[i * 4 + 1] << 16)
             | ((uint32_t)data[i * 4 + 2] << 8)
             | ((uint32_t)data[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
    ctx->bitcount = 0;
}

static void sha256_update(sha256_ctx_t *ctx, const void *in, size_t len) {
    const uint8_t *p = (const uint8_t *)in;
    size_t idx = (size_t)((ctx->bitcount >> 3) & 63ULL);
    ctx->bitcount += (uint64_t)len << 3;
    if (idx > 0) {
        size_t take = 64 - idx;
        if (len < take) {
            memcpy(ctx->buffer + idx, p, len);
            return;
        }
        memcpy(ctx->buffer + idx, p, take);
        sha256_transform(ctx, ctx->buffer);
        p += take;
        len -= take;
    }
    while (len >= 64) {
        sha256_transform(ctx, p);
        p += 64;
        len -= 64;
    }
    if (len > 0) {
        memcpy(ctx->buffer, p, len);
    }
}

static void sha256_final_hex(sha256_ctx_t *ctx, char out_hex[65]) {
    static const char HEX[] = "0123456789abcdef";
    size_t idx = (size_t)((ctx->bitcount >> 3) & 63ULL);
    ctx->buffer[idx++] = 0x80;
    if (idx > 56) {
        memset(ctx->buffer + idx, 0, 64 - idx);
        sha256_transform(ctx, ctx->buffer);
        idx = 0;
    }
    memset(ctx->buffer + idx, 0, 56 - idx);
    for (int i = 0; i < 8; i++) {
        ctx->buffer[56 + i] = (uint8_t)(ctx->bitcount >> (56 - i * 8));
    }
    sha256_transform(ctx, ctx->buffer);
    for (int i = 0; i < 8; i++) {
        uint32_t v = ctx->state[i];
        out_hex[i * 8 + 0] = HEX[(v >> 28) & 0xf];
        out_hex[i * 8 + 1] = HEX[(v >> 24) & 0xf];
        out_hex[i * 8 + 2] = HEX[(v >> 20) & 0xf];
        out_hex[i * 8 + 3] = HEX[(v >> 16) & 0xf];
        out_hex[i * 8 + 4] = HEX[(v >> 12) & 0xf];
        out_hex[i * 8 + 5] = HEX[(v >> 8) & 0xf];
        out_hex[i * 8 + 6] = HEX[(v >> 4) & 0xf];
        out_hex[i * 8 + 7] = HEX[v & 0xf];
    }
    out_hex[64] = '\0';
}

static inline uint64_t xorshift64s(uint64_t *s) {
    uint64_t x = *s;
    if (x == 0) x = 0x9e3779b97f4a7c15ULL;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *s = x;
    return x * 0x2545f4914f6cdd1dULL;
}

static void fill_prng_bytes(uint8_t *dst, size_t len, uint64_t *rng) {
    size_t off = 0;
    while (off + 8 <= len) {
        uint64_t v = xorshift64s(rng);
        memcpy(dst + off, &v, 8);
        off += 8;
    }
    if (off < len) {
        uint64_t v = xorshift64s(rng);
        memcpy(dst + off, &v, len - off);
    }
}

static int write_file_atomic(const char *path, const uint8_t *buf, size_t len, bool do_fsync) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    if (do_fsync) fsync(fd);
    close(fd);
    return 0;
}

static void hash_file_into(sha256_ctx_t *ctx, const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        uint64_t missing = 0xffffffffffffffffULL;
        sha256_update(ctx, &missing, sizeof(missing));
        return;
    }
    struct stat st;
    if (fstat(fd, &st) == 0) {
        uint64_t sz = (uint64_t)st.st_size;
        sha256_update(ctx, &sz, sizeof(sz));
    }
    uint8_t buf[16384];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        sha256_update(ctx, buf, (size_t)n);
    }
    close(fd);
}

static bool check_all_zero(const uint8_t *p, size_t len) {
    uint64_t acc = 0;
    const uint64_t *w = (const uint64_t *)p;
    size_t words = len / 8;
    for (size_t i = 0; i < words; i++) {
        acc |= w[i];
    }
    return acc == 0;
}

static bool verify_fresh_alloc_zero(void) {
    uint8_t *p = mmap(NULL, ALLOC_CHECK_BYTES, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return false;
    bool ok = check_all_zero(p, ALLOC_CHECK_BYTES);
    munmap(p, ALLOC_CHECK_BYTES);
    return ok;
}

static void format_oracle_json(
    char *out,
    size_t out_cap,
    const uint8_t *heap,
    const uint8_t *dyn_hold,
    uint64_t seq,
    bool check_alloc
) {
    bool bss_ok = check_all_zero(g_bss_zero_canary, sizeof(g_bss_zero_canary));
    bool alloc_ok = check_alloc ? verify_fresh_alloc_zero() : true;

    sha256_ctx_t hctx;
    char heap_hex[65];
    sha256_init(&hctx);
    sha256_update(&hctx, heap, HEAP_BYTES);
    uint8_t has_dyn = (dyn_hold != NULL) ? 1 : 0;
    sha256_update(&hctx, &has_dyn, 1);
    if (dyn_hold != NULL) {
        sha256_update(&hctx, dyn_hold, DYN_HOLD_BYTES);
    }
    sha256_final_hex(&hctx, heap_hex);

    char shm_hex[65];
    sha256_init(&hctx);
    hash_file_into(&hctx, "/dev/shm/state.bin");
    sha256_final_hex(&hctx, shm_hex);

    char fs_hex[65];
    sha256_init(&hctx);
    for (int slot = 0; slot < NUM_WORK_SLOTS; slot++) {
        char path[64];
        snprintf(path, sizeof(path), "/work/slot_%02d.dat", slot);
        sha256_update(&hctx, path, strlen(path) + 1);
        if (access(path, F_OK) == 0) {
            uint8_t present = 1;
            sha256_update(&hctx, &present, 1);
            hash_file_into(&hctx, path);
        } else {
            uint8_t present = 0;
            sha256_update(&hctx, &present, 1);
        }
    }
    /* Verify transient garbage file is never present at quiescent points! */
    uint8_t trash_exists = (access("/work/transient_garbage.bin", F_OK) == 0) ? 1 : 0;
    sha256_update(&hctx, &trash_exists, 1);
    sha256_final_hex(&hctx, fs_hex);

    snprintf(
        out,
        out_cap,
        "{\"pid\":%u,\"bss_zero_ok\":%s,\"alloc_zero_ok\":%s,\"seq\":%llu,"
        "\"heap_sha256\":\"%s\",\"shm_sha256\":\"%s\",\"fs_tree_sha256\":\"%s\"}\n",
        (unsigned)getpid(),
        bss_ok ? "true" : "false",
        alloc_ok ? "true" : "false",
        (unsigned long long)seq,
        heap_hex,
        shm_hex,
        fs_hex
    );
}

static void drop_page_cache(void) {
    int fd = open("/proc/sys/vm/drop_caches", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t _w = write(fd, "3\n", 2);
        (void)_w;
        close(fd);
    }
}

static void do_quiescent_snapshot(int root_fd, int step_pv_fd, int do_drop_caches) {
    sync();
    int frozen = (ioctl(root_fd, FIFREEZE, 0) == 0);
    if (do_drop_caches) {
        drop_page_cache();
    }
    (void)ioctl(step_pv_fd, STEP_IOC_SNAPSHOT, 0);
    if (frozen) {
        (void)ioctl(root_fd, FITHAW, 0);
    }
}

static int open_step_pv_device(void) {
    int fd = open("/dev/step_pv", O_RDWR | O_CLOEXEC);
    if (fd >= 0) return fd;
    FILE *f = fopen("/sys/class/misc/step_pv/dev", "r");
    if (f) {
        unsigned maj = 0, min = 0;
        if (fscanf(f, "%u:%u", &maj, &min) == 2) {
            mknod("/dev/step_pv", S_IFCHR | 0600, makedev(maj, min));
        }
        fclose(f);
    }
    return open("/dev/step_pv", O_RDWR | O_CLOEXEC);
}

static void resident_worker_loop(void) {
    signal(SIGPIPE, SIG_IGN);

    int step_pv_fd = open_step_pv_device();
    if (step_pv_fd < 0) {
        perror("open /dev/step_pv");
        _exit(11);
    }
    int root_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        perror("open /");
        _exit(12);
    }

    uint8_t *heap = mmap(NULL, HEAP_BYTES, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (heap == MAP_FAILED) {
        perror("mmap 32 MiB heap");
        _exit(13);
    }

    /* Populate initial 32 MiB resident heap, /dev/shm/state.bin, and /work baseline files. */
    uint64_t init_rng = 0x53544550564d0001ULL;
    fill_prng_bytes(heap, HEAP_BYTES, &init_rng);

    uint8_t *scratch = malloc(65536);
    if (!scratch) _exit(14);
    fill_prng_bytes(scratch, 65536, &init_rng);
    write_file_atomic("/dev/shm/state.bin", scratch, 32768, false);
    for (int i = 0; i < 4; i++) {
        char path[64];
        snprintf(path, sizeof(path), "/work/slot_%02d.dat", i);
        fill_prng_bytes(scratch, 16384, &init_rng);
        write_file_atomic(path, scratch, 16384, true);
    }
    sync();

    int listen_fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd < 0) {
        perror("socket AF_VSOCK");
        _exit(15);
    }
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_ANY;
    addr.svm_port = VSOCK_PORT;
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind AF_VSOCK");
        _exit(16);
    }
    if (listen(listen_fd, 64) < 0) {
        perror("listen AF_VSOCK");
        _exit(17);
    }

    uint64_t guest_seq = 0;
    uint8_t *dyn_hold = NULL;
    uint8_t *trash_file_buf = malloc(256 * 1024);
    if (!trash_file_buf) _exit(18);
    memset(trash_file_buf, 0xA5, 256 * 1024);

    for (;;) {
        int conn = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (conn < 0) {
            if (errno == EINTR) continue;
            usleep(1000);
            continue;
        }

        char cmd[256];
        size_t pos = 0;
        while (pos + 1 < sizeof(cmd)) {
            ssize_t n = recv(conn, cmd + pos, 1, 0);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                break;
            }
            if (cmd[pos] == '\n') {
                pos++;
                break;
            }
            pos++;
        }
        cmd[pos] = '\0';

        char resp[512];
        resp[0] = '\0';

        if (strncmp(cmd, "PING", 4) == 0) {
            snprintf(resp, sizeof(resp), "{\"status\":\"ok\",\"pid\":%u}\n", (unsigned)getpid());
        } else if (strncmp(cmd, "QUIESCE", 7) == 0) {
            int drop_caches = 0;
            sscanf(cmd + 7, "%d", &drop_caches);
            format_oracle_json(resp, sizeof(resp), heap, dyn_hold, guest_seq, true);
            do_quiescent_snapshot(root_fd, step_pv_fd, drop_caches);
        } else if (strncmp(cmd, "INSPECT", 7) == 0) {
            int drop_caches = 0;
            sscanf(cmd + 7, "%d", &drop_caches);
            if (drop_caches) {
                drop_page_cache();
            }
            format_oracle_json(resp, sizeof(resp), heap, dyn_hold, guest_seq, true);
        } else if (strncmp(cmd, "STEP", 4) == 0) {
            unsigned long long seed_in = 1;
            int drop_caches = 0;
            sscanf(cmd + 4, "%llu %d", &seed_in, &drop_caches);
            uint64_t rng = (uint64_t)seed_in ^ ((guest_seq + 1ULL) * 0x9e3779b97f4a7c15ULL);
            guest_seq++;

            /* 1. Mutate 48 random 4 KiB pages + zero 8 random 4 KiB pages in 32 MiB heap. */
            for (int i = 0; i < 48; i++) {
                size_t pg = (size_t)(xorshift64s(&rng) % HEAP_PAGES);
                fill_prng_bytes(heap + pg * 4096UL, 4096UL, &rng);
            }
            for (int i = 0; i < 8; i++) {
                size_t pg = (size_t)(xorshift64s(&rng) % HEAP_PAGES);
                memset(heap + pg * 4096UL, 0, 4096UL);
            }

            /* 2. Mutate /dev/shm/state.bin (16..64 KiB). */
            size_t shm_len = (16UL + (size_t)(xorshift64s(&rng) % 49UL)) * 1024UL;
            fill_prng_bytes(scratch, shm_len, &rng);
            write_file_atomic("/dev/shm/state.bin", scratch, shm_len, false);

            /* 3. Create/modify 3 files and rm 2 files on root ext4 (/work/slot_XX.dat). */
            for (int i = 0; i < 3; i++) {
                int slot = (int)(xorshift64s(&rng) % NUM_WORK_SLOTS);
                size_t flen = (1UL + (size_t)(xorshift64s(&rng) % 8UL)) * 4096UL;
                char path[64];
                snprintf(path, sizeof(path), "/work/slot_%02d.dat", slot);
                fill_prng_bytes(scratch, flen, &rng);
                write_file_atomic(path, scratch, flen, true);
            }
            for (int i = 0; i < 2; i++) {
                int slot = (int)(xorshift64s(&rng) % NUM_WORK_SLOTS);
                char path[64];
                snprintf(path, sizeof(path), "/work/slot_%02d.dat", slot);
                unlink(path);
            }

            /* 4. Write & fsync a 2 MiB transient file then rm it to exercise ext4 BlockAlloc unbind! */
            int tfd = open("/work/transient_garbage.bin", O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
            if (tfd >= 0) {
                trash_file_buf[0] = (uint8_t)(rng & 0xffU) | 1U;
                for (int c = 0; c < 8; c++) {
                    ssize_t _w = write(tfd, trash_file_buf, 256 * 1024);
                    (void)_w;
                }
                fsync(tfd);
                close(tfd);
                unlink("/work/transient_garbage.bin");
            }

            /* 5. Toggle a 4 MiB cross-step dynamic allocation (`dyn_hold`): allocated & dirtied
                  when absent (committed to StepStore!), then munmap'd on the following step to
                  force 1,024 cross-step `PagePatch::UnbindZero` + HVA memset(0) transitions! */
            if (dyn_hold != NULL) {
                munmap(dyn_hold, DYN_HOLD_BYTES);
                dyn_hold = NULL;
            } else {
                uint8_t *p = mmap(NULL, DYN_HOLD_BYTES, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (p != MAP_FAILED) {
                    for (size_t off = 0; off < DYN_HOLD_BYTES; off += 4096UL) {
                        uint64_t w = xorshift64s(&rng) | 1ULL;
                        memcpy(p + off, &w, sizeof(w));
                        p[off + 4095] = (uint8_t)(w & 0xffU) | 0x80U;
                    }
                    dyn_hold = p;
                }
            }

            /* 6. Allocate, dirty every 4 KiB page of, and munmap 64 MiB transient garbage RAM
                  to exercise intra-step step_pv FreePFN filtering + host HVA memset(0)! */
            uint8_t *trash_ram = mmap(NULL, TRASH_BYTES, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (trash_ram != MAP_FAILED) {
                uint64_t stamp = rng | 0xdeadbeefcafebabeULL;
                for (size_t off = 0; off < TRASH_BYTES; off += 4096UL) {
                    memcpy(trash_ram + off, &stamp, sizeof(stamp));
                    trash_ram[off + 4095] = 0x5AU;
                }
                munmap(trash_ram, TRASH_BYTES);
            }

            /* Pre-compute oracle digest before quiescent snapshot so checkout recovery returns to
               accept() immediately without redundant hashing! */
            format_oracle_json(resp, sizeof(resp), heap, dyn_hold, guest_seq, true);
            do_quiescent_snapshot(root_fd, step_pv_fd, drop_caches);
        }

        if (resp[0] != '\0') {
            size_t rlen = strlen(resp);
            size_t sent = 0;
            while (sent < rlen) {
                ssize_t n = send(conn, resp + sent, rlen - sent, MSG_NOSIGNAL);
                if (n <= 0) {
                    if (n < 0 && errno == EINTR) continue;
                    break;
                }
                sent += (size_t)n;
            }
        }
        close(conn);
    }
}

int main(void) {
    (void)mount(NULL, "/", NULL, MS_REMOUNT | MS_NOATIME, NULL);
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/dev", 0755);
    mkdir("/work", 0755);
    (void)mount("proc", "/proc", "proc", 0, NULL);
    (void)mount("sysfs", "/sys", "sysfs", 0, NULL);
    (void)mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    mkdir("/dev/shm", 01777);
    (void)mount("tmpfs", "/dev/shm", "tmpfs", 0, "mode=1777");

    pid_t pid = fork();
    if (pid == 0) {
        resident_worker_loop();
        _exit(0);
    }

    for (;;) {
        int status = 0;
        pid_t w = waitpid(-1, &status, 0);
        if (w == pid) {
            fprintf(stderr, "FATAL: resident fuzz worker (pid=%d) exited status=0x%x\n", pid, status);
            sync();
            reboot(LINUX_REBOOT_CMD_RESTART);
            _exit(1);
        }
    }
}
"#;

fn main() -> Result<()> {
    let args = Args::parse();
    let fc_bin = absolutize(&args.firecracker)?;
    let kernel_bin = absolutize(&args.kernel)?;

    if !fc_bin.exists() {
        bail!("firecracker-stepvm binary not found at {}", fc_bin.display());
    }
    if !kernel_bin.exists() {
        bail!("guest vmlinux not found at {}", kernel_bin.display());
    }

    let tmp = TempDir::new().context("create step-fuzz tempdir")?;
    let base_ext4 = tmp.path().join("fuzz_base.ext4");
    build_fuzz_rootfs(tmp.path(), &base_ext4)?;

    let modes: Vec<&str> = match args.mode.as_str() {
        "both" => vec!["block", "dax"],
        "block" => vec!["block"],
        "dax" => vec!["dax"],
        other => bail!("invalid --mode {other:?} (expected 'both', 'block', or 'dax')"),
    };

    let mut all_metrics = Vec::new();
    for (idx, mode) in modes.iter().enumerate() {
        let mode_seed = args.seed.wrapping_add((idx as u64) * 0x1000_0003);
        let metrics = run_mode_iron_cage(
            &fc_bin,
            &kernel_bin,
            &base_ext4,
            tmp.path(),
            mode,
            args.ops_per_mode,
            args.vcpus,
            args.mem_mib,
            mode_seed,
        )?;
        all_metrics.push(metrics);
    }

    println!("\n======================================================================");
    println!("  step-fuzz Gate G3 Differential Rollback SHA-256 Iron-Cage Summary");
    println!("======================================================================");
    let mut grand_total_ops = 0usize;
    for m in &all_metrics {
        grand_total_ops += m.total_ops;
        let (p50_p, p95_p, p99_p) = percentiles(&m.pause_ms_samples);
        let (p50_c, p95_c, p99_c) = percentiles(&m.checkout_ms_samples);
        println!(
            "Mode: {:<5} | total_ops={} (steps={}, checkouts={}) | resident_pid={} (constant) | SHA-256 match=100.00% | load_state_fork={}",
            m.fs_mode,
            m.total_ops,
            m.step_ops,
            m.checkout_ops,
            m.resident_pid,
            if m.load_state_verified { "PASS" } else { "SKIP" }
        );
        let avg_step_kib = if m.step_ops > 0 {
            (m.step_saved_bytes as f64) / (m.step_ops as f64) / 1024.0
        } else {
            0.0
        };
        println!(
            "  pause_ms    (PIO 0x0514 step) : P50={:.3} ms | P95={:.3} ms | P99={:.3} ms | step_saved_bytes={} ({:.1} KiB/step, base={}) | unbound_pages={}",
            p50_p, p95_p, p99_p, m.step_saved_bytes, avg_step_kib, m.baseline_saved_bytes, m.total_unbound_pages
        );
        println!(
            "  checkout_ms (in-place reset)  : P50={:.3} ms | P95={:.3} ms | P99={:.3} ms | restored_bytes={} | zeroed_pages={}",
            p50_c, p95_c, p99_c, m.total_restored_bytes, m.total_zeroed_pages
        );
        println!(
            "  store_dag   (persistent tree) : verified_states={} | oracle_table_sha256={}",
            m.store_states_verified, m.oracle_table_sha256
        );
    }
    println!(
        "GRAND TOTAL VERIFIED OPERATIONS: {} / {} (0 mismatches, 0 zero-canary corruptions)",
        grand_total_ops, grand_total_ops
    );
    println!("======================================================================");
    Ok(())
}

fn absolutize(p: &Path) -> Result<PathBuf> {
    if p.is_absolute() {
        Ok(p.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(p))
    }
}

fn build_fuzz_rootfs(work_dir: &Path, out_ext4: &Path) -> Result<()> {
    println!("[step-fuzz] Building static guest fuzz daemon & 128 MiB 4KiB-block ext4 rootfs...");
    let c_path = work_dir.join("fuzz_guest.c");
    fs::write(&c_path, FUZZ_GUEST_C_SRC)?;

    let staging = work_dir.join("staging");
    for sub in ["sbin", "proc", "sys", "dev", "work", "tmp"] {
        fs::create_dir_all(staging.join(sub))?;
    }
    let init_bin = staging.join("sbin/fuzz-init");

    let gcc_status = Command::new("gcc")
        .args(["-static", "-O3", "-Wall", "-Wextra", "-o"])
        .arg(&init_bin)
        .arg(&c_path)
        .status()
        .context("invoke gcc -static")?;
    if !gcc_status.success() {
        bail!("gcc -static failed with {gcc_status}");
    }

    let f = File::create(out_ext4)?;
    f.set_len(128 * 1024 * 1024)?;
    drop(f);

    let mkfs_status = Command::new("mkfs.ext4")
        .args(["-F", "-q", "-b", "4096", "-d"])
        .arg(&staging)
        .arg(out_ext4)
        .status()
        .context("invoke mkfs.ext4")?;
    if !mkfs_status.success() {
        bail!("mkfs.ext4 failed with {mkfs_status}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_mode_iron_cage(
    fc_bin: &Path,
    kernel_bin: &Path,
    base_ext4: &Path,
    root_tmp: &Path,
    fs_mode: &str,
    total_ops: usize,
    vcpus: u8,
    mem_mib: u64,
    seed: u64,
) -> Result<ModeMetrics> {
    println!(
        "\n[step-fuzz/{fs_mode}] Starting {total_ops}-op iron-cage differential test (vcpus={vcpus}, mem_mib={mem_mib})..."
    );
    let mode_dir = root_tmp.join(format!("run_{fs_mode}"));
    let _ = fs::remove_dir_all(&mode_dir);
    fs::create_dir_all(&mode_dir)?;

    let rootfs_path = mode_dir.join("rootfs.ext4");
    clone_sparse_file(base_ext4, &rootfs_path)?;
    let store_dir = mode_dir.join("store");
    fs::create_dir_all(&store_dir)?;

    let api_sock = mode_dir.join("api.sock");
    let vsock_uds = mode_dir.join("vm.vsock");

    let vm = boot_fuzz_vm(
        fc_bin,
        kernel_bin,
        &api_sock,
        &vsock_uds,
        &store_dir,
        &rootfs_path,
        fs_mode,
        vcpus,
        mem_mib,
    )?;

    wait_for_guest_ping(&vm.vsock_uds, Duration::from_secs(15))?;

    let drop_caches_flag = usize::from(fs_mode == "block");

    // 1. Capture baseline State_1 via QUIESCE.
    let base_oracle: GuestOracleDigest = serde_json::from_str(
        &vsock_command(&vm.vsock_uds, &format!("QUIESCE {drop_caches_flag}\n"), Duration::from_secs(30))?,
    )
    .context("parse baseline QUIESCE digest")?;
    if !base_oracle.bss_zero_ok || !base_oracle.alloc_zero_ok {
        bail!(
            "[{fs_mode}] baseline zero-page check failed: bss={}, alloc={}",
            base_oracle.bss_zero_ok,
            base_oracle.alloc_zero_ok
        );
    }

    let status0 = uds_http_json(&vm.api_sock, "GET", "/stepvm/status", None)?;
    let base_state_id = status0["head_state_id"]
        .as_u64()
        .ok_or_else(|| anyhow!("missing head_state_id after baseline QUIESCE: {status0}"))?;

    let expected_pid = base_oracle.pid;
    let mut oracle_table: HashMap<u64, GuestOracleDigest> = HashMap::new();
    let mut state_history: Vec<u64> = vec![base_state_id];
    oracle_table.insert(base_state_id, base_oracle);

    let mut rng = Xorshift64::new(seed);
    let mut step_ops = 0usize;
    let mut checkout_ops = 0usize;
    let mut pause_ms_samples = Vec::with_capacity(total_ops);
    let mut checkout_ms_samples = Vec::with_capacity(total_ops / 2);
    let baseline_saved_bytes = status0["last_saved_bytes"].as_u64().unwrap_or(0);
    let mut step_saved_bytes = 0u64;
    let mut total_unbound_pages = status0["last_unbound_pages"].as_u64().unwrap_or(0);
    let mut total_restored_bytes = 0u64;
    let mut total_zeroed_pages = 0usize;

    for op_idx in 1..=total_ops {
        let do_step = state_history.len() < 2 || (rng.next_range(100) < 70);
        if do_step {
            let step_seed = rng.next_u64();
            let raw = vsock_command(
                &vm.vsock_uds,
                &format!("STEP {step_seed} {drop_caches_flag}\n"),
                Duration::from_secs(30),
            )
            .with_context(|| format!("[{fs_mode}] op #{op_idx} STEP failed"))?;
            let digest: GuestOracleDigest = serde_json::from_str(&raw)
                .with_context(|| format!("[{fs_mode}] op #{op_idx} parse STEP JSON: {raw}"))?;

            if digest.pid != expected_pid {
                bail!(
                    "[{fs_mode}] op #{op_idx} resident_pid changed! expected={}, got={}",
                    expected_pid,
                    digest.pid
                );
            }
            if !digest.bss_zero_ok || !digest.alloc_zero_ok {
                bail!(
                    "[{fs_mode}] op #{op_idx} zero-canary corrupted on STEP! bss={}, alloc={}",
                    digest.bss_zero_ok,
                    digest.alloc_zero_ok
                );
            }

            let st = uds_http_json(&vm.api_sock, "GET", "/stepvm/status", None)?;
            let new_state_id = st["head_state_id"]
                .as_u64()
                .ok_or_else(|| anyhow!("missing head_state_id on op #{op_idx}: {st}"))?;
            let pause_ms = st["last_pause_ms"].as_f64().unwrap_or(0.0);
            step_saved_bytes += st["last_saved_bytes"].as_u64().unwrap_or(0);
            total_unbound_pages += st["last_unbound_pages"].as_u64().unwrap_or(0);

            pause_ms_samples.push(pause_ms);
            oracle_table.insert(new_state_id, digest);
            state_history.push(new_state_id);
            step_ops += 1;
        } else {
            let pick = state_history[rng.next_range(state_history.len())];
            let co_resp = uds_http_json(
                &vm.api_sock,
                "POST",
                "/stepvm/checkout",
                Some(&json!({ "state_id": pick })),
            )
            .with_context(|| format!("[{fs_mode}] op #{op_idx} POST /stepvm/checkout({pick})"))?;

            let co_ms = co_resp["checkout_ms"].as_f64().unwrap_or(0.0);
            total_restored_bytes += co_resp["restored_bytes"].as_u64().unwrap_or(0);
            total_zeroed_pages += co_resp["zeroed_pages"].as_u64().unwrap_or(0) as usize;
            checkout_ms_samples.push(co_ms);

            let raw = vsock_command(
                &vm.vsock_uds,
                &format!("INSPECT {drop_caches_flag}\n"),
                Duration::from_secs(30),
            )
            .with_context(|| format!("[{fs_mode}] op #{op_idx} INSPECT after checkout({pick})"))?;
            let actual: GuestOracleDigest = serde_json::from_str(&raw)
                .with_context(|| format!("[{fs_mode}] op #{op_idx} parse INSPECT JSON: {raw}"))?;

            let expected = oracle_table
                .get(&pick)
                .ok_or_else(|| anyhow!("missing oracle entry for state {pick}"))?;

            if &actual != expected {
                bail!(
                    "[{fs_mode}] SHA-256 MISMATCH at op #{op_idx} after checkout(state_id={pick})!\n  expected: {expected:?}\n  actual:   {actual:?}"
                );
            }
            checkout_ops += 1;
        }

        if op_idx % 100 == 0 {
            let (p50_p, _, p99_p) = percentiles(&pause_ms_samples);
            let (p50_c, _, p99_c) = percentiles(&checkout_ms_samples);
            println!(
                "  [{fs_mode}] progress {op_idx}/{total_ops} (steps={step_ops}, checkouts={checkout_ops}, states={}) | pause P50/P99={p50_p:.2}/{p99_p:.2} ms | checkout P50/P99={p50_c:.2}/{p99_c:.2} ms",
                state_history.len()
            );
        }
    }

    // Also verify `POST /stepvm/admin` (`pin`) + `PUT /stepvm/load_state` (`use_shared_pool: true`)
    // against a historical state from the Oracle table!
    let verify_id = state_history[state_history.len() / 2];
    let _ = uds_http_json(
        &vm.api_sock,
        "POST",
        "/stepvm/admin",
        Some(&json!({ "action": "pin", "state_id": verify_id })),
    )?;
    drop(vm);

    let fork_dir = mode_dir.join("fork_verify");
    fs::create_dir_all(&fork_dir)?;
    let fork_rootfs = fork_dir.join("rootfs.ext4");
    clone_sparse_file(&rootfs_path, &fork_rootfs)?;
    let fork_api = fork_dir.join("api.sock");
    let fork_vsock = fork_dir.join("vm.vsock");

    let fork_child = spawn_fc(fc_bin, &fork_api)?;
    let fork_vm = RunningVm {
        child: fork_child,
        api_sock: fork_api,
        vsock_uds: fork_vsock,
    };
    wait_for_file(&fork_vm.api_sock, Duration::from_secs(5))?;
    let _ = uds_http_json(
        &fork_vm.api_sock,
        "PUT",
        "/stepvm/load_state",
        Some(&json!({
            "store_dir": store_dir,
            "state_id": verify_id,
            "fs_mode": fs_mode,
            "rootfs_path": fork_rootfs,
            "vsock_uds_path": fork_vm.vsock_uds,
            "use_shared_pool": true,
            "resume_vm": true,
        })),
    )?;
    let fork_raw = vsock_command(
        &fork_vm.vsock_uds,
        &format!("INSPECT {drop_caches_flag}\n"),
        Duration::from_secs(15),
    )?;
    let fork_digest: GuestOracleDigest = serde_json::from_str(&fork_raw)?;
    let expected_fork = oracle_table.get(&verify_id).unwrap();
    if &fork_digest != expected_fork {
        bail!(
            "[{fs_mode}] load_state(use_shared_pool=true) SHA-256 MISMATCH for state {verify_id}!\n  expected: {expected_fork:?}\n  actual:   {fork_digest:?}"
        );
    }
    drop(fork_vm);

    // Reopen StepStore directly on host to verify persistent DAG metadata & compute oracle table SHA-256.
    let reopened = StepStore::open(&store_dir)?;
    let persisted_states = reopened.list_states();
    if persisted_states.len() != state_history.len() {
        bail!(
            "[{fs_mode}] StepStore persisted state count mismatch: expected {}, got {}",
            state_history.len(),
            persisted_states.len()
        );
    }
    let mut table_hasher = Sha256::new();
    for sid in &state_history {
        let entry = oracle_table.get(sid).unwrap();
        table_hasher.update(sid.to_le_bytes());
        table_hasher.update(serde_json::to_vec(entry)?);
    }
    let oracle_table_sha256 = format!("{:x}", table_hasher.finalize());

    Ok(ModeMetrics {
        fs_mode: fs_mode.to_string(),
        total_ops,
        step_ops,
        checkout_ops,
        resident_pid: expected_pid,
        pause_ms_samples,
        checkout_ms_samples,
        baseline_saved_bytes,
        step_saved_bytes,
        total_unbound_pages,
        total_restored_bytes,
        total_zeroed_pages,
        load_state_verified: true,
        store_states_verified: persisted_states.len(),
        oracle_table_sha256,
    })
}

#[allow(clippy::too_many_arguments)]
fn boot_fuzz_vm(
    fc_bin: &Path,
    kernel_bin: &Path,
    api_sock: &Path,
    vsock_uds: &Path,
    store_dir: &Path,
    rootfs_path: &Path,
    fs_mode: &str,
    vcpus: u8,
    mem_mib: u64,
) -> Result<RunningVm> {
    let child = spawn_fc(fc_bin, api_sock)?;
    let vm = RunningVm {
        child,
        api_sock: api_sock.to_path_buf(),
        vsock_uds: vsock_uds.to_path_buf(),
    };
    wait_for_file(api_sock, Duration::from_secs(5))?;

    let _ = uds_http_json(
        api_sock,
        "PUT",
        "/stepvm/config",
        Some(&json!({
            "store_dir": store_dir,
            "fs_mode": fs_mode,
            "parent_state_id": Value::Null,
            "rootfs_path": rootfs_path,
            "sync_on_step": false,
        })),
    )?;

    let _ = uds_http_json(
        api_sock,
        "PUT",
        "/machine-config",
        Some(&json!({
            "vcpu_count": vcpus,
            "mem_size_mib": mem_mib,
            "smt": vcpus > 1 && vcpus.is_multiple_of(2),
            "track_dirty_pages": true,
        })),
    )?;

    let root_args = if fs_mode == "dax" {
        "root=/dev/pmem0 rw rootflags=dax=always"
    } else {
        "root=/dev/vda rw rootflags=discard"
    };
    let boot_args = format!(
        "console=ttyS0 reboot=k panic=1 pci=off quiet init=/sbin/fuzz-init {root_args} init_on_alloc=1 init_on_free=0 page_poison=0"
    );
    let _ = uds_http_json(
        api_sock,
        "PUT",
        "/boot-source",
        Some(&json!({
            "kernel_image_path": kernel_bin,
            "boot_args": boot_args,
        })),
    )?;

    if fs_mode == "dax" {
        let _ = uds_http_json(
            api_sock,
            "PUT",
            "/pmem/rootfs",
            Some(&json!({
                "id": "rootfs",
                "path_on_host": rootfs_path,
                "root_device": false,
                "read_only": false,
            })),
        )?;
    } else {
        let _ = uds_http_json(
            api_sock,
            "PUT",
            "/drives/rootfs",
            Some(&json!({
                "drive_id": "rootfs",
                "path_on_host": rootfs_path,
                "is_root_device": false,
                "is_read_only": false,
            })),
        )?;
    }

    let cid = if fs_mode == "dax" { 42 } else { 41 };
    let _ = uds_http_json(
        api_sock,
        "PUT",
        "/vsock",
        Some(&json!({
            "guest_cid": cid,
            "uds_path": vsock_uds,
        })),
    )?;

    let _ = uds_http_json(
        api_sock,
        "PUT",
        "/actions",
        Some(&json!({ "action_type": "InstanceStart" })),
    )?;

    Ok(vm)
}

fn spawn_fc(fc_bin: &Path, api_sock: &Path) -> Result<Child> {
    let _ = fs::remove_file(api_sock);
    let serial_log_path = api_sock.with_file_name("serial.log");
    let serial_log = File::create(&serial_log_path)
        .with_context(|| format!("create {}", serial_log_path.display()))?;
    let stderr_log = serial_log.try_clone()?;
    Command::new(fc_bin)
        .arg("--api-sock")
        .arg(api_sock)
        .arg("--no-seccomp")
        .stdin(Stdio::null())
        .stdout(Stdio::from(serial_log))
        .stderr(Stdio::from(stderr_log))
        .spawn()
        .with_context(|| format!("spawn {}", fc_bin.display()))
}

fn wait_for_file(p: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if p.exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(5));
    }
    bail!("timed out waiting for {}", p.display())
}

fn wait_for_guest_ping(vsock_uds: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut last_err = String::new();
    while Instant::now() < deadline {
        if vsock_uds.exists() {
            match vsock_command(vsock_uds, "PING\n", Duration::from_millis(500)) {
                Ok(resp) if resp.contains("\"ok\"") => return Ok(()),
                Ok(other) => last_err = format!("unexpected resp: {other}"),
                Err(e) => last_err = format!("{e:#}"),
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    let serial_log_path = vsock_uds.with_file_name("serial.log");
    let serial_tail = fs::read_to_string(&serial_log_path).unwrap_or_default();
    bail!(
        "timed out waiting for guest fuzz daemon on {} (last_err={last_err})\n--- serial.log ---\n{serial_tail}",
        vsock_uds.display()
    )
}

fn vsock_command(vsock_uds: &Path, cmd_line: &str, timeout: Duration) -> Result<String> {
    let deadline = Instant::now() + timeout;
    let mut last_err = String::new();

    while Instant::now() < deadline {
        match try_vsock_command_once(vsock_uds, cmd_line, timeout) {
            Ok(line) => return Ok(line),
            Err(e) => {
                last_err = format!("{e:#}");
                thread::sleep(Duration::from_millis(2));
            }
        }
    }
    bail!("vsock command {:?} timed out: {}", cmd_line.trim(), last_err)
}

fn try_vsock_command_once(vsock_uds: &Path, cmd_line: &str, timeout: Duration) -> Result<String> {
    let mut stream = UnixStream::connect(vsock_uds)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let connect_line = format!("CONNECT {GUEST_VSOCK_PORT}\n");
    stream.write_all(connect_line.as_bytes())?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut ack = String::new();
    reader.read_line(&mut ack)?;
    if !ack.starts_with("OK ") {
        bail!("vsock handshake rejected: {:?}", ack.trim());
    }

    stream.write_all(cmd_line.as_bytes())?;
    stream.flush()?;

    let mut resp = String::new();
    reader.read_line(&mut resp)?;
    if resp.trim().is_empty() {
        bail!("empty vsock response");
    }
    Ok(resp)
}

fn uds_http_json(
    api_sock: &Path,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<Value> {
    let mut stream = UnixStream::connect(api_sock)
        .with_context(|| format!("connect {}", api_sock.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    let payload = match body {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };

    let req_hdr = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        )
    };

    stream.write_all(req_hdr.as_bytes())?;
    if !payload.is_empty() {
        stream.write_all(&payload)?;
    }
    stream.flush()?;

    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let hdr_end = loop {
        let n = stream
            .read(&mut tmp)
            .with_context(|| format!("read HTTP headers for {method} {path}"))?;
        if n == 0 {
            bail!("unexpected EOF reading HTTP headers for {method} {path}");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
    let status_line = hdr_str.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);

    let mut content_len = 0usize;
    for line in hdr_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    if code == 204 {
        content_len = 0;
    }

    let body_start = hdr_end + 4;
    let total_needed = body_start + content_len;
    while buf.len() < total_needed {
        let n = stream
            .read(&mut tmp)
            .with_context(|| format!("read HTTP body for {method} {path}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body_bytes = &buf[body_start..buf.len().min(total_needed)];

    if !(200..300).contains(&code) {
        bail!(
            "{method} {path} returned HTTP {code}: {}",
            String::from_utf8_lossy(body_bytes)
        );
    }
    if body_bytes.is_empty() {
        return Ok(Value::Null);
    }
    Ok(serde_json::from_slice(body_bytes)?)
}

fn clone_sparse_file(src: &Path, dst: &Path) -> Result<()> {
    let status = Command::new("cp")
        .args(["--reflink=auto", "--sparse=always", "-f"])
        .arg(src)
        .arg(dst)
        .status()?;
    if !status.success() {
        bail!("cp --sparse=always failed with {status}");
    }
    Ok(())
}

fn percentiles(samples: &[f64]) -> (f64, f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let pick = |p: f64| -> f64 {
        let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    };
    (pick(0.50), pick(0.95), pick(0.99))
}
