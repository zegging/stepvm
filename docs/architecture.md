# `stepvm` Architecture Specification

`stepvm` is a step-level MicroVM snapshot, in-place rollback, and zero-copy parallel branching engine designed for stateful AI Agent sandboxes on Linux KVM.

---

## 1. Domain Ubiquitous Language (DDD Glossary)

| Domain Term | Chinese Equivalent | Canonical Definition |
|---|---|---|
| **Host KVM** | 宿主机 KVM | The Linux kernel `kvm.ko` / `kvm-intel.ko` / `kvm-amd.ko` module managing hardware virtualization, Extended Page Tables (`EPT`/`NPT`), and `KVM_GET_DIRTY_LOG`. |
| **Host VMM** | 宿主机 VMM | The user-space `firecracker-stepvm` process managing a MicroVM instance (`vm_fd`, `vcpu_fd`s, Guest RAM `mmap`, and VirtIO devices). |
| **Guest Kernel** | 客户机内核 | The Linux `7.0` kernel executing inside the MicroVM with built-in `CONFIG_STEP_PV=y`, `CONFIG_VMGENID=y`, `CONFIG_VIRTIO_PMEM=y`, and `CONFIG_FS_DAX=y`. |
| **Quiescent Point** | 静止点 | The deterministic barrier inside the guest where `envd` executes `sync()`, `ioctl(FIFREEZE)`, optional `drop_caches=3`, and `ioctl(/dev/step_pv, STEP_IOC_SNAPSHOT)` before triggering PIO `0x0514`. |
| **Shared Metadata Region** | 协同共享元数据区 | Physically contiguous guest pages allocated by `step_pv` and registered via PIO `0x0510`, carrying the dynamic `FreePFN Bitmap`, 32-byte host entropy seed, and UTC wall-clock timestamp. |
| **FreePFN Bitmap** | 空闲物理页号位图 | A `1 bit / 4 KiB` bitmap (`ceil(max_pfn / 8)` bytes) exported by `step_pv` inside `stop_machine()` after draining all Per-CPU Pagesets (`PCP`) back to the Buddy Allocator (`1` = free page). |
| **Block Allocation Bitmap** | 块分配位图 | The `ext4` block-group allocation bitmap parsed read-only by `firecracker-stepvm` to filter unlinked `4 KiB` filesystem blocks (`0` = unallocated block). |
| **Direct Access Mode (`DAX`)** | 直接访问模式 | Route A (`--fs-mode=dax`): `virtio-pmem` exposes `rootfs.ext4` inside a dedicated KVM memory slot mounted with `-o dax=always`, bypassing the Guest Page Cache completely. |
| **CoW Radix Tree** | 写时复制基数树 | A 3-level, 512-ary persistent tree (`2 KiB` nodes, `nodes[0]` Zero Sentinel Node) mapping `32-bit` guest/disk PFNs (`0 .. 2^27` = `512 GiB` span) to `SlotId`s via `O(log_512 N)` Path-Copying. |
| **Slot Arena** | 定长槽位存储池 | Sparse file `arena.bin` storing deduplicated non-zero `4 KiB` pages tracked by `u32` `Slot Reference Count`s and physically reclaimed via `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)`. |
| **In-Place Differential Reset** | 原位差分重置 | Same-`vm_fd` rollback (`checkout(StateID)`) that prunes identical Radix subtrees, rewrites only differing `4 KiB` pages, resets vCPU/KVM/VirtIO state in-process, and preserves untouched `EPT` entries. |
| **Shared Memfd Pool** | 共享 memfd 页池 | Host `shmem` (`memfd_create`) pool mapped `MAP_PRIVATE` across `K` forked VMM processes and populated on-demand via `UFFDIO_CONTINUE(UFFDIO_CONTINUE_MODE_WP)`. |

---

## 2. System Topology and License Isolation Boundary

```mermaid
flowchart TB
    subgraph APACHE["Apache-2.0 User-Space Workspace"]
        SDK["step-cli (stepvm) & Python SDK (Sandbox / AsyncSandbox)"]
        DAEMON["crates/step-daemon: HTTP Control Plane, StateID DAG, OCI Baker, Isolated netns/TAP"]
        STORE["crates/step-store: 3-Level 512-ary CoW Radix Tree (2 KiB Nodes) & 4 KiB Slot Arena"]
        FORKD["crates/uffd-forkd: SharedMemfdPool (shmem) + MAP_PRIVATE + UFFDIO_CONTINUE"]
        FC["patches/firecracker: PIO 0x0510/0x0514 Trap, Dual Bitmap Filter, Same-vm_fd Checkout"]
        ENVD["patches/envd: Short-Lived vsock HTTP (Connection: close) & Quiescent Step Endpoints"]
    end

    subgraph GPL["GPL-2.0-only Physically Isolated Guest Kernel (kernel/step_pv/)"]
        PV["Linux 7.0 Built-in step_pv Driver (CONFIG_STEP_PV=y, Two-Stage PCP Drain, CRNG/vmgenid Reseed)"]
    end

    SDK <-->|"HTTP / JSON"| DAEMON
    DAEMON <-->|"UDS HTTP"| FC
    DAEMON <-->|"virtio-vsock (:49983)"| ENVD
    DAEMON <--> FORKD
    FC <--> STORE
    FORKD <--> STORE
    ENVD -->|"ioctl(STEP_IOC_SNAPSHOT)"| PV
    PV <-->|"PIO 0x0510/0x0514 + Shared Metadata Region"| FC
```

1. **Strict License Isolation**: All user-space crates (`crates/*`), the Python SDK (`sdk/python`), and upstream patch sets (`patches/firecracker`, `patches/envd`) are licensed under `Apache-2.0`. The guest kernel driver resides exclusively under `kernel/step_pv/` under `GPL-2.0-only` and communicates with `firecracker-stepvm` strictly across hardware port I/O (`0x0510` / `0x0514`) and the guest-allocated `Shared Metadata Region` ABI.
2. **Pinned Reproducible Upstreams**: The repository contains zero vendored third-party trees. Build scripts reset upstream `firecracker`, `e2b-runtime` (`envd`), and `linux-7.0` to exact commit hashes before applying minimal patch files.

---

## 3. Quiescent Snapshot Pipeline: Dual Filesystem Modes

```mermaid
sequenceDiagram
    participant D as step-daemon
    participant E as Guest envd (vsock)
    participant K as Guest Kernel (step_pv)
    participant V as Host VMM (firecracker-stepvm)
    participant S as StepStore (index.bin + arena.bin)

    D->>E: POST /stepvm/step {cmd, drop_caches}
    E->>E: Run /bin/sh -c cmd -> capture stdout/stderr/exit_code
    E->>K: sync() + ioctl(/, FIFREEZE)
    opt Route B (--fs-mode=block)
        E->>K: write "3" > /proc/sys/vm/drop_caches
    end
    E->>K: ioctl(/dev/step_pv, STEP_IOC_SNAPSHOT)
    K->>K: Stage 1 (Process Context): drain_all_pages(NULL)
    K->>K: Stage 2 (stop_machine): local_irq_save + drain_local_pages + walk zone->free_area
    K->>V: outl(1, 0x0514) -> VM-Exit (IoOut)
    V->>V: Flush KVM complete_fast_pio_out (%rip += 2) & pause peer vCPUs + block workers
    V->>V: Merge KVM_GET_DIRTY_LOG | VMM DMA dirty bits
    V->>V: Filter FreePFN Bitmap + ext4 Block Allocation Bitmap
    V->>V: User-space memset(0) on newly freed/unbound dirty pages
    V->>S: commit_step(PagePatch::Write | PagePatch::UnbindZero)
    V->>V: Inject 32 B getrandom seed + UTC wall-clock + STEP_FLAG_RESTORED
    V->>K: Resume vCPUs (no vsock TRANSPORT_RESET on forward step!)
    K->>K: add_vmfork_randomness() + do_settimeofday64()
    E->>K: ioctl(/, FITHAW)
    E-->>D: 200 OK {stdout, stderr, exit_code} (Connection: close)
```

| Dimension | Route A: `--fs-mode=dax` (Default) | Route B: `--fs-mode=block` |
|---|---|---|
| **VirtIO Device & Mount** | `virtio-pmem` (`/dev/pmem0`, `-o dax=always`) in KVM memslot with `KVM_MEM_LOG_DIRTY_PAGES` | `virtio-blk` (`/dev/vda`, `-o discard`) with `StepBlockDirtyTracker` |
| **Guest Page Cache Cost** | **`0 B`** (CPU loads/stores map directly through `EPT` to host file cache) | Eliminated at snapshot barrier via `FIFREEZE` + `drop_caches=3` |
| **Cross-Step Hot File Read** | Full memory-bus speed across steps (no cache drop) | Re-reads from host page cache via `virtio-blk` after step boundary |
| **Deleted File Filtering** | `KVM_GET_DIRTY_LOG` intersected with `ext4` `Block Allocation Bitmap` | `StepBlockDirtyTracker` intersected with `ext4` `Block Allocation Bitmap` |
| **Nested Docker `overlayfs`** | Requires explicit non-DAX volume for `upperdir` | **100% transparent compatibility** |

---

## 4. Storage Engine, Physical Zero Invariant, and TRIM Garbage Collection

```mermaid
flowchart LR
    subgraph TREE["3-Level 512-ary CoW Radix Tree (index.bin)"]
        R1["State_1 Root (2 KiB)"]
        R2["State_2 Root (2 KiB, Path-Copied)"]
        Z0["nodes[0]: Zero Sentinel Node (Self-Loop -> ZERO_TOMBSTONE_SLOT = 0)"]
        L2_SHARED["Shared L2 Node (refcount = 2)"]
        L1_OLD["State_1 L1 Leaf (refcount = 1)"]
        L1_NEW["State_2 L1 Leaf (refcount = 1)"]
    end

    subgraph ARENA["4 KiB Slot Arena (arena.bin on Host NVMe)"]
        S1["Slot 1: Resident Heap Page (slot_refcount = 2)"]
        S2["Slot 2: Temporary Build Page (slot_refcount = 1 -> 0 on delete)"]
    end

    R1 --> Z0
    R2 --> Z0
    R1 --> L2_SHARED
    R2 --> L2_SHARED
    L2_SHARED --> L1_OLD
    L2_SHARED --> L1_NEW
    L1_OLD --> S1
    L1_OLD --> S2
    L1_NEW --> S1
    L1_NEW -.->|"UnbindZero -> Tombstone 0"| Z0
```

1. **Physical-Zero Invariant on Unbind (`A-04`)**: The guest Linux kernel boots with `init_on_alloc=1 init_on_free=0 page_poison=0`. Freeing a page leaves stale non-zero bytes in Guest RAM. Whenever `FreePFN == 1` unbinds an existing `SlotId` to `ZERO_TOMBSTONE_SLOT (0)` (or discards an in-step dirty free page), `firecracker-stepvm` **synchronously executes a user-space `memset(hva, 0, 4096)`** on the `GuestMemoryMmap` address (without calling `MADV_DONTNEED`, keeping the `EPT` leaf hot). Consequently, `Guest HVA == 0` and `StepStore == ZERO_TOMBSTONE_SLOT` remain 100% consistent across arbitrary multi-step rollbacks.
2. **Coalesced NVMe Hole-Punching (`V3`)**: Every `2 KiB` Radix node (`[u32; 512]`) and every `4 KiB` Arena slot carries an exact `u32` reference count. Deleting an unpinned historical `StateID` decrements its root refcount recursively; slots reaching `slot_refcount == 0` enter `pending_free`, coalesce into contiguous byte ranges, and execute `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` to return physical blocks immediately to the host `ext4`/`XFS` filesystem.

---

## 5. Same-`vm_fd` In-Place Differential Reset (`checkout`) and Zero-Copy Fork (`uffd-forkd`)

### 5.1 Seven Critical Kernel & VMM Safety Invariants (`A-01`–`A-07`)

| ID | Subsystem | Invariant Enforced in `stepvm` |
|---|---|---|
| **`A-01`** | `kernel/step_pv` | **Two-Stage PCP Drain**: Call `drain_all_pages(NULL)` in process context first (because it acquires sleeping mutex `pcpu_drain_mutex`), then run IRQ-disabled `drain_local_pages(NULL)` inside `stop_machine()`. |
| **`A-02`** | `kernel/step_pv` | **Dynamic `max_pfn` Bitmap**: Size the `FreePFN Bitmap` from `max_pfn` (not `totalram_pages()`), covering the x86 `3~4 GiB` PCI/MMIO hole (`4 GiB` RAM spans `GPA 0..5 GiB`, `max_pfn = 0x140000` -> `160 KiB`). |
| **`A-03`** | `firecracker-stepvm` | **Ordered Same-`vm_fd` Reset**: Restore `vcpu_fd` in strict `set_sregs -> set_regs -> set_xcrs -> set_xsave2 -> set_lapic -> set_msrs -> set_mp_state -> set_vcpu_events` order (skipping `set_cpuid2`), force `kvm_clock_data.flags = 0`, drain all VirtIO `EventFd`s, and emit `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` **only** on `checkout`/`load_state`. |
| **`A-04`** | `firecracker-stepvm` + `step-store` | **Unbind & HVA `memset(0)` Coupling**: Never leave stale non-zero bytes in Guest RAM for any PFN recorded as `ZERO_TOMBSTONE_SLOT` in `StepStore`, and protect `[shm_pfn .. shm_pfn + alloc_pages)` from being self-filtered. |
| **`A-05`** | `kernel/step_pv` | **Synchronous Post-Resume Entropy & UTC Sync**: Before exiting `STEP_IOC_SNAPSHOT`, consume the host-injected 32-byte seed via `add_vmfork_randomness()` (reseeding CRNG generation + waking `vmgenid`) and update `CLOCK_REALTIME` while `CLOCK_MONOTONIC` rolls back seamlessly. |
| **`A-06`** | `crates/uffd-forkd` | **Three-Mode `MAP_PRIVATE` `shmem` Registration**: Map `SharedMemfdPool` with `MAP_PRIVATE`, negotiate `MISSING_SHMEM | MINOR_SHMEM | WP_HUGETLBFS_SHMEM | PAGEFAULT_FLAG_WP` (disabling `WP_ASYNC`), resolve reads via `UFFDIO_CONTINUE(MODE_WP)`, and resolve writes via `UFFDIO_WRITEPROTECT(0)` (`do_wp_page()` private `4 KiB` split). |
| **`A-07`** | `step-daemon` + `firecracker-stepvm` | **Disabling KVM Async `#PF` (`no-kvmapf` + `KVM_X86_DISABLE_EXITS_HLT`) & `SharedMemfdPool` DAX Registration for CoW Preservation**: In Linux `7.0` (`virt/kvm/async_pf.c:67`), `async_pf_execute()` hardcodes `FOLL_WRITE` even on guest read faults, and `arch/x86/kvm/x86.c:13934` still queues artificial-halt `async_pf` unless **both** `kvm_hlt_in_guest(kvm)` (`KVM_CAP_X86_DISABLE_EXITS` with `KVM_X86_DISABLE_EXITS_HLT`) **and** `!kvm_can_deliver_async_pf(vcpu)` (`no-kvmapf` / `MSR_KVM_ASYNC_PF_EN = 0`) hold. In addition, KVM opportunistically probes `FOLL_WRITE` on writable `MAP_PRIVATE` VMAs unless write-protected via `userfaultfd`. `stepvm` enforces both KVM flags and backs both Guest RAM and `virtio-pmem` DAX from `SharedMemfdPool` under `UFFDIO_CONTINUE(MODE_WP)`, preserving 100% zero-copy read sharing. |

---

## 6. Bare-Metal Verification & Benchmark Results (`V1`–`V4`)

Measured on a 16-thread `x86_64` Linux `7.0.0-30-generic` bare-metal KVM host (`python:3.12-slim` OCI rootfs, `4 vCPU`, `4 GiB` Guest RAM). Raw telemetry is archived in [`bench/results/v1_v4_summary.json`](../bench/results/v1_v4_summary.json).

| Gate | Workload & Configuration | Pass Criterion | E2B Embed Baseline | `stepvm` v0.1 Measured | Improvement |
|---|---|---|---|---|---|
| **`V1`** | `4 GiB` VM (`1.5 GiB` resident `state_svc`) + `300 MiB` write + `500 MiB` exited heap + `800 MiB` read -> subsequent `echo` steps (`--fs-mode=block`) | `saved_bytes < 5 MiB` & `pause_ms < 10 ms` | `2,201.59 MiB` / `6,258.72 ms` | **`3.770 MiB`** P50 / **`5.062 ms`** P50 | **`584x` smaller / `1,236x` faster** |
| **`V2`** | 100 mixed steps + 20 random `checkout(State_k)` rollbacks x 5 continuation steps (`--fs-mode=dax`) | `100%` SHA-256 & PID match, `checkout_ms` P50 `< 15 ms` | `222.16 ms` P50 (`682.43 ms` P95, spawns new VM) | **`12.999 ms`** P50 (`32.031 ms` P95, `20/20` same-PID & SHA-256) | **`17.1x` faster P50** |
| **`V3`** | 100 mixed steps (`991.60 MiB` cumulative delta) + delete 90 / 100 intermediate snapshots | Storage amp `< 1.3x` & NVMe physical reclaim `> 90%` | `13.88x` amp / `0.0%` physical reclaim | **`1.0257x`** amp / **`99.98%`** dead-slot reclaim (`737.92 MiB` punched) | **`13.5x` lower amp + instant TRIM** |
| **`V4`** | Cross-step `800 MiB` DAX hot read + 8-way `fork(count=8)` on `1.5 GiB` resident VM + `50 MiB`/branch writes | 8-branch added host PSS `< 600 MiB` | `3,468.0 MiB` HugePages (`785.05 ms` fork) | **`5.232 GiB/s`** DAX read (`4.848 MiB` saved); **`579.57 MiB`** on-demand / **`566.95 MiB`** post-12-GiB-scan delta (`422.57 ms` fork) | **`6.0x` lower memory delta** |

