# `stepvm` — Millisecond Step-Level Snapshot, In-Place Rollback & Zero-Copy Branching Sandbox for AI Agents

[简体中文](./README.zh-CN.md) | [Architecture Specification](./docs/architecture.md) | [架构与真机评测深度报告](./docs/zh-CN/architecture-and-benchmarks.md)

`stepvm` is a hardware-isolated Linux KVM MicroVM sandbox engine built for stateful AI Agents (tree-of-thought code execution, RL rollouts, speculative tool calls, and interactive debugging). Every `step(cmd)` automatically commits a differential `4 KiB`-granular memory + filesystem snapshot in **`~5–9 ms`**, rolls back a live `4 GiB` MicroVM to any historical `StateID` in-place on the **same `vm_fd` in `13.0 ms` P50** without killing resident processes, reclaims **`99.98%`** of deleted snapshot blocks on host NVMe via `FALLOC_FL_PUNCH_HOLE`, and forks **8 parallel MicroVM branches** over a shared `memfd` (`UFFDIO_CONTINUE`) in **`422.6 ms`** while adding only **`579.6 MiB`** of host physical memory (including `8 x 50 MiB = 400 MiB` of private per-branch writes).

![stepvm v0.1 vs. E2B Embed — Bare-Metal V1–V4 Benchmark Summary](./bench/results/charts/v1_v4_vs_e2b.png)

---

## 1. Bare-Metal Benchmark Summary (`stepvm` v0.1 vs. E2B Embed)

All benchmarks execute on real `/dev/kvm` bare metal (`Linux 7.0.0-30-generic x86_64`, 16 hardware threads, NVMe `ext4`, `python:3.12-slim` OCI rootfs, `4 vCPU`, `4 GiB` Guest RAM). Full JSON telemetry: [`bench/results/v1_v4_summary.json`](./bench/results/v1_v4_summary.json).

| Gate | Scenario (`4 vCPU`, `4 GiB` MicroVM) | E2B Embed Baseline | `stepvm` v0.1 | Gain |
|---|---|---|---|---|
| **`V1` Step Cost** | `1.5 GiB` resident `state_svc` + `300 MiB` disk write + `500 MiB` exited compiler heap + `800 MiB` file read -> subsequent `echo` steps (`--fs-mode=block`) | `2,201.59 MiB` saved / `6,258.72 ms` pause | **`3.770 MiB`** saved P50 / **`5.062 ms`** pause P50 | **`584x` smaller / `1,236x` faster** |
| **`V2` In-Place Rollback** | 100 mixed steps + 20 random `checkout(State_k)` rollbacks x 5 continuation steps (`--fs-mode=dax`) | `222.16 ms` P50 (`682.43 ms` P95, spawns new VM) | **`12.999 ms`** P50 (`32.031 ms` P95, **same `fc_pid` & `svc_pid`**, `100%` SHA-256) | **`17.1x` faster P50** |
| **`V3` Storage & TRIM GC** | 100 mixed steps (`991.60 MiB` payload) -> delete 90 / 100 intermediate snapshots | `13.88x` amplification / `0.0%` physical reclaim | **`1.0257x`** amplification / **`99.98%`** dead-slot NVMe reclaim (`737.92 MiB` punched) | **`13.5x` lower amp + online GC** |
| **`V4` DAX + 8-Way Fork** | Cross-step `800 MiB` hot file read + 8-way parallel `fork(count=8)` on `1.5 GiB` VM + `50 MiB`/branch private writes | `3,468.0 MiB` HugePages (`785.05 ms` fork) | **`5.232 GiB/s`** DAX read (`4.848 MiB` saved); **`579.57 MiB`** on-demand / **`566.95 MiB`** post-12-GiB-scan PSS delta (`422.57 ms` fork) | **`6.0x` lower memory delta** |
| **`G3` Iron-Cage Fuzz** | `1,000` randomized `step` / `checkout` / `fork` ops (`500 block + 500 dax`) | N/A | **`1,000 / 1,000` (`100.00%` SHA-256 match, `0` zero-canary corruptions, `2.12 ms` `dax` checkout P50)** | Verified bit-exact |

---

## 2. System Architecture Overview

```mermaid
flowchart TB
    SDK["CLI (stepvm) & Zero-Dependency Python SDK (Sandbox / AsyncSandbox)"]
    DAEMON["step-daemon (HTTP/JSON Control Plane, OCI -> State_0 Baker, Isolated netns/TAP)"]
    STORE["step-store (3-Level 512-ary CoW Radix Tree + 4 KiB Slot Arena + Hole-Punch TRIM)"]
    FORKD["uffd-forkd (SharedMemfdPool + MAP_PRIVATE + UFFDIO_CONTINUE MODE_WP)"]
    FC["firecracker-stepvm (PIO 0x0510/0x0514 Trap, Dual Dirty/Free Bitmap Filter, Same-vm_fd Checkout)"]
    GUEST["Linux 7.0 Guest Kernel (CONFIG_STEP_PV=y, FreePFN Bitmap, CRNG/vmgenid Reseed) + Patched envd"]

    SDK <-->|"HTTP / JSON"| DAEMON
    DAEMON <-->|"UDS HTTP"| FC
    DAEMON <-->|"virtio-vsock (:49983)"| GUEST
    DAEMON <--> FORKD
    FC <--> STORE
    FORKD <--> STORE
    GUEST <-->|"PIO 0x0510/0x0514 + Shared Metadata Region"| FC
```

### Key Technical Mechanisms

1. **Guest-Cooperative `FreePFN` & `ext4` Block Filtering (`kernel/step_pv` + `firecracker-stepvm`)**:
   - At the end of each step, guest `envd` freezes `/` (`FIFREEZE`) and invokes `ioctl(/dev/step_pv, STEP_IOC_SNAPSHOT)`.
   - `step_pv` executes a two-stage Per-CPU Pageset (`PCP`) drain (`drain_all_pages(NULL)` in process context followed by `drain_local_pages(NULL)` inside `stop_machine()`), walks Buddy `free_area` lists to populate a dynamic `FreePFN Bitmap`, and traps to the VMM via PIO `0x0514`.
   - `firecracker-stepvm` intersects `KVM_GET_DIRTY_LOG | VMM_DMA_Dirty` against both the `FreePFN Bitmap` and the `ext4` `Block Allocation Bitmap`, discarding exited compiler heaps (`500 MiB -> 0 B`) and deleted temporary build files (`300 MiB -> 0 B`), while synchronously zeroing (`memset(hva, 0, 4096)`) unbound free pages in Guest RAM so future rollbacks remain bit-exact without tearing down `EPT` mappings.
2. **Dual Filesystem Modes (`--fs-mode=dax` Default, `--fs-mode=block` Compatible)**:
   - **Route A (`--fs-mode=dax`)**: Exposes `rootfs.ext4` via `virtio-pmem` (`-o dax=always`) in a dirty-logged KVM memory slot, completely eliminating Guest Page Cache duplication and sustaining **`5.23 GiB/s`** cross-step hot reads without `drop_caches`.
   - **Route B (`--fs-mode=block`)**: Uses `virtio-blk` (`-o discard`) with `FIFREEZE` + `drop_caches=3` at the snapshot barrier, preserving 100% compatibility with nested Docker `overlayfs`.
3. **3-Level 512-ary `CoW Radix Tree` & `4 KiB` `Slot Arena` (`crates/step-store`)**:
   - Maps `32-bit` Guest RAM + Disk PFNs (`512 GiB` address span) via `2 KiB` fixed-size nodes (`nodes[0]` Zero Sentinel Node) and `u32` reference counts.
   - Deleting any historical snapshot punches contiguous physical holes (`fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)`) into `arena.bin`, reclaiming `99.98%` of dead NVMe blocks online without breaking descendant snapshots.
4. **Same-`vm_fd` `In-Place Differential Reset` (`checkout`)**:
   - Computes `diff_states(head_id, target_id)` in `O(|Delta|)` via 1 GiB / 2 MiB Subtree Pruning, restores Guest RAM and Disk concurrently (`std::thread::scope` + `1 MiB` coalesced `pread64` + zero-copy `pwritev`), resets vCPU registers/APIC/clocks/VirtIO queues in-process, injects a fresh 32-byte host entropy seed (`add_vmfork_randomness()` + `vmgenid`) and UTC wall-clock timestamp, and resumes in **`13.0 ms` P50** while keeping all untouched `EPT` page tables warm.
5. **Zero-Copy Parallel Branching (`crates/uffd-forkd`)**:
   - Maps one `SharedMemfdPool` (`shmem`) across both Guest RAM and `virtio-pmem` DAX with `MAP_PRIVATE`, serves read faults via `UFFDIO_CONTINUE(UFFDIO_CONTINUE_MODE_WP)`, splits private `4 KiB` CoW pages only on `UFFD_PAGEFAULT_FLAG_WP` writes, and disables Linux `7.0` KVM Async `#PF` (`no-kvmapf` + `KVM_X86_DISABLE_EXITS_HLT`) so `async_pf_execute(FOLL_WRITE)` never breaks read sharing.

---

## 3. Repository Layout & License Isolation

All user-space components (`crates/*`, `sdk/python`, `patches/firecracker`, `patches/envd`, `bench/*`) are licensed under **`Apache-2.0`**. The guest kernel driver is physically isolated under [`kernel/step_pv/`](./kernel/step_pv) under **`GPL-2.0-only`** and interacts with user space strictly over hardware PIO (`0x0510` / `0x0514`) and the guest-allocated `Shared Metadata Region`.

```text
stepvm/
├── crates/
│   ├── step-store/       # 3-level 512-ary CoW Radix Tree + 4 KiB Slot Arena + Hole-Punch GC
│   ├── uffd-forkd/       # SharedMemfdPool (shmem) + UFFDIO_CONTINUE / WP fault server
│   ├── step-daemon/      # HTTP/JSON orchestrator, OCI -> State_0 baker, netns/TAP manager
│   ├── step-cli/         # `stepvm` CLI binary
│   └── step-fuzz/        # 1,000-op randomized /dev/kvm SHA-256 differential fuzzer
├── kernel/step_pv/       # Linux 7.0 built-in guest driver (GPL-2.0-only, physically isolated)
├── patches/
│   ├── firecracker/      # Minimal engine patch against pinned Firecracker commit
│   └── envd/             # Quiescent `/stepvm/step` & `/quiesce` patch against pinned E2B envd
├── sdk/python/           # Zero-dependency Python 3.10+ SDK (`Sandbox` & `AsyncSandbox`)
├── build/                # Reproducible build scripts (`build_kernel.sh`, `build_firecracker.sh`, ...)
├── bench/                # Bare-metal V1–V4 verification suite, results JSON, and chart plotter
└── docs/                 # English & Simplified Chinese architecture specifications
```

---

## 4. Quickstart

### 4.1 Prerequisites & Full Build

Requires Linux `x86_64` with `/dev/kvm`, `userfaultfd` enabled, Rust `1.89+`, Go `1.23+`, Python `3.10+`, `e2fsprogs` (`mkfs.ext4`), and `docker` (for exporting OCI rootfs tarballs).

```bash
# Build Guest Linux 7.0 vmlinux, patched envd, patched firecracker-stepvm, and all Rust binaries into dist/
make build-all

# Start the local step-daemon orchestrator (default: http://127.0.0.1:7654)
./dist/step-daemon --listen 127.0.0.1:7654 --data-dir /var/tmp/stepvm
```

### 4.2 CLI Usage (`stepvm`)

```bash
# 1. Bake a pre-warmed State_0 template from any OCI image (~2.9 s)
./dist/stepvm image-build python:3.12-slim --name py312 --fs-mode dax

# 2. Launch a 4 vCPU / 4 GiB MicroVM sandbox from State_0
./dist/stepvm create --image py312 --fs-mode dax --vcpus 4 --mem-mib 4096

# 3. Execute agent steps (each step commits an immutable StateID in ~5-9 ms)
./dist/stepvm step sbx-<id> "echo 'v1' > /work/app.py"
./dist/stepvm step sbx-<id> "echo 'broken' > /work/app.py"

# 4. Roll back in-place on the same vm_fd in ~13 ms (resident processes stay alive!)
./dist/stepvm checkout sbx-<id> 2

# 5. Fork 8 parallel zero-copy branches for speculative tree search
./dist/stepvm fork sbx-<id> --count 8

# 6. Destroy sandbox and clean up isolated network namespace
./dist/stepvm destroy sbx-<id>
```

### 4.3 Python SDK (`Sandbox` & `AsyncSandbox`)

```python
import sys
sys.path.insert(0, "sdk/python/src")
from stepvm import Sandbox

with Sandbox.create(image="python:3.12-slim", fs_mode="dax", vcpus=4, mem_mib=4096) as sbx:
    s1 = sbx.step("python3 -c \"open('/work/plan.txt', 'w').write('candidate A')\"")
    print(f"Committed State {s1.state_id}: saved={s1.saved_bytes / 1048576:.2f} MiB, pause={s1.pause_ms:.2f} ms")

    s2 = sbx.step("rm -f /work/plan.txt")

    # Instant same-vm_fd rollback back to s1.state_id
    chk = sbx.checkout(s1.state_id)
    print(f"Rolled back to State {chk.state_id} in {chk.checkout_ms:.2f} ms")

    # Zero-copy 8-way parallel fork for speculative execution
    branches = sbx.fork(count=8)
    try:
        out, _, _ = branches[0].exec_nosnap("cat /work/plan.txt")
        assert out.strip() == "candidate A"
    finally:
        for b in branches:
            b.close()
```

---

## 5. Reproducing All Verification & Benchmark Gates

```bash
# Unit tests (includes 500 MiB NVMe hole-punch GC & 8-way UFFDIO_CONTINUE CoW tests)
make test-unit

# 1,000-operation real /dev/kvm SHA-256 differential iron-cage fuzzer (500 block + 500 dax)
./dist/step-fuzz --ops-per-mode 500 --mode both

# Full V1-V4 bare-metal benchmark suite + Matplotlib comparison dashboard
python3 -u bench/run_v1_v4.py
python3 bench/plot_results.py
```

---

## 6. License

- User-space crates, CLI, Python SDK, benchmarks, and patch sets: **Apache License 2.0** ([`LICENSE`](./LICENSE)).
- Isolated Linux guest kernel driver (`kernel/step_pv/`): **GNU General Public License v2.0 only** ([`kernel/LICENSE.GPL-2.0`](./kernel/LICENSE.GPL-2.0)).
