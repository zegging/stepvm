# `stepvm` v0.1 架构规范与裸金属真机评测报告

本文档使用领域驱动设计（DDD）统一标准词汇（Ubiquitous Language）与受控主动语态规范（约 70% ASD-STE100 严格度），系统阐述 `stepvm` 的跨层协同机制、7 项内核与虚拟化安全不变量（`A-01` 至 `A-07`）以及 `G1`–`G4` / `V1`–`V4` 裸金属真机实测数据。

---

## 1. 领域统一词汇表（DDD Ubiquitous Language）

| 标准中文术语 | 英文规范术语 | 唯一工程定义 |
|---|---|---|
| **宿主机 KVM** | **Host KVM** | 宿主机 Linux 内核中的 `kvm.ko` / `kvm-intel.ko` / `kvm-amd.ko` 模块，负责管理硬件虚拟化上下文、扩展页表（`EPT` / `NPT`）与脏页位图（`KVM_GET_DIRTY_LOG`）。 |
| **宿主机 VMM** | **Host VMM** | 宿主机用户态运行的 `firecracker-stepvm` 进程，持有单个 MicroVM 的 `vm_fd`、`vcpu_fd`、客户机内存 `mmap` 区与 VirtIO 虚拟设备状态。 |
| **客户机内核** | **Guest Kernel** | 沙箱内运行的定制 Linux `7.0` 内核（静态内建 `CONFIG_STEP_PV=y`、`CONFIG_VMGENID=y`、`CONFIG_VIRTIO_PMEM=y` 与 `CONFIG_FS_DAX=y`）。 |
| **静止点** | **Quiescent Point** | 客户机 `envd` 在每步命令退出后执行 `sync()`、`ioctl(FIFREEZE)`、可选 `drop_caches=3` 与 `ioctl(/dev/step_pv, STEP_IOC_SNAPSHOT)` 并触发端口 `0x0514` 同步退出的确定性屏障。 |
| **协同共享元数据区** | **Shared Metadata Region** | `step_pv` 在客户机启动时申请并通过端口 `0x0510` 登记的一段物理连续页，用于承载动态 `FreePFN` 位图、32 字节宿主机随机数种子与 UTC 真实时间戳。 |
| **空闲物理页号位图** | **FreePFN Bitmap** | `step_pv` 在 `stop_machine()` 屏障内排空所有每 CPU 页集（`PCP`）后扫描伙伴分配器（Buddy Allocator）导出的位图（`1 bit / 4 KiB`，位 `1` 代表空闲可丢弃页）。 |
| **块分配位图** | **Block Allocation Bitmap** | `ext4` 文件系统各块组的块占用位图；`firecracker-stepvm` 只读解析该位图以剔除已删除文件遗留的未分配 `4 KiB` 物理块（位 `0` 代表未分配块）。 |
| **直接访问模式** | **Direct Access Mode (`DAX`)** | 路线 A（`--fs-mode=dax`）：通过 `virtio-pmem` 将宿主机 `rootfs.ext4` 暴露为独立 KVM 内存槽并以 `-o dax=always` 挂载，使读写直接穿透 `EPT` 而不产生客户机页缓存。 |
| **写时复制基数树** | **CoW Radix Tree** | `step-store` 中的 3 层 512 叉持久化索引树（`2 KiB` 定长节点，`nodes[0]` 为只读零哨兵节点），以路径复制（Path-Copying）映射 `512 GiB` 地址空间内的 `4 KiB` 页。 |
| **定长槽位存储池** | **Slot Arena** | 稀疏文件 `arena.bin`；按 `4 KiB` 定长槽位存储非零差异页，由 `u32` 引用计数追踪并在归零时通过 `fallocate(FALLOC_FL_PUNCH_HOLE)` 释放宿主机 NVMe 物理块。 |
| **原位差分重置** | **In-Place Differential Reset** | 在同一个 `vm_fd` 与宿主机进程内执行 `checkout(StateID)`：利用子树剪枝求取差异页集，并发覆写内存与磁盘差异页，重置 vCPU 与 VirtIO 状态并保留未改动页的 `EPT` 表项。 |
| **共享 memfd 页池** | **Shared Memfd Pool** | `uffd-forkd` 维护的宿主机 `shmem`（`memfd_create`）页池；多个子分支 VMM 以 `MAP_PRIVATE` 映射该池，并通过 `UFFDIO_CONTINUE(MODE_WP)` 零拷贝共享只读页。 |

---

## 2. 系统拓扑与开源许可证物理隔离边界

```mermaid
flowchart TB
    subgraph APACHE["Apache-2.0 宿主机与用户态工作区"]
        CLI["step-cli (stepvm) 与 Python SDK (Sandbox / AsyncSandbox)"]
        DAEMON["crates/step-daemon: HTTP 控制面、StateID 状态树、OCI 预热烘焙器、独立 netns/TAP"]
        STORE["crates/step-store: 3 层 512 叉 CoW Radix Tree (2 KiB 节点) 与 4 KiB Slot Arena"]
        FORKD["crates/uffd-forkd: SharedMemfdPool (RAM + DAX 统一页池) 与 UFFDIO_CONTINUE"]
        FC["patches/firecracker: PIO 0x0510/0x0514 拦截、双位图过滤、同 vm_fd 并发原位回退"]
        ENVD["patches/envd: 短连接 vsock HTTP (Connection: close) 与静止点步进端点"]
    end

    subgraph GPL["GPL-2.0-only 物理隔离客户机内核区 (kernel/step_pv/)"]
        PV["Linux 7.0 内建 step_pv 驱动 (CONFIG_STEP_PV=y、两阶段 PCP 排空、CRNG/vmgenid 重播)"]
    end

    CLI <-->|"HTTP / JSON"| DAEMON
    DAEMON <-->|"UDS HTTP"| FC
    DAEMON <-->|"virtio-vsock (:49983)"| ENVD
    DAEMON <--> FORKD
    FC <--> STORE
    FORKD <--> STORE
    ENVD -->|"ioctl(STEP_IOC_SNAPSHOT)"| PV
    PV <-->|"PIO 0x0510/0x0514 + 协同共享元数据区"| FC
```

1. **物理许可证隔离**：所有用户态 Rust Crate（`crates/*`）、Python SDK（`sdk/python`）以及上游补丁集（`patches/firecracker`、`patches/envd`）均遵循 `Apache-2.0`。客户机内核驱动独立存放在 `kernel/step_pv/` 下并遵循 `GPL-2.0-only`，仅通过硬件 I/O 端口 `0x0510` / `0x0514` 与协同共享元数据区二进制协议与 VMM 交互，无任何跨许可证代码耦合。
2. **上游源码固定哈希构建**：仓库不直接混入第三方上游源码树；`build/scripts/*.sh` 在构建时自动将 `firecracker`、`e2b`（`envd`）与 `linux-7.0` 检出至固定 Commit Hash 后打入最小化补丁。

---

## 3. 静止点步进快照流水线与双文件系统模式

```mermaid
sequenceDiagram
    participant D as step-daemon
    participant E as 客户机 envd (vsock)
    participant K as 客户机内核 (step_pv)
    participant V as 宿主机 VMM (firecracker-stepvm)
    participant S as StepStore (index.bin + arena.bin + vms/)

    D->>E: POST /stepvm/step {cmd, drop_caches}
    E->>E: 执行 /bin/sh -c cmd 并采集 stdout/stderr/exit_code
    E->>K: sync() + ioctl(/, FIFREEZE)
    opt 路线 B (--fs-mode=block)
        E->>K: write "3" > /proc/sys/vm/drop_caches
    end
    E->>K: ioctl(/dev/step_pv, STEP_IOC_SNAPSHOT)
    K->>K: 阶段 1 (进程上下文): drain_all_pages(NULL)
    K->>K: 阶段 2 (stop_machine): local_irq_save + drain_local_pages + 扫描 free_area
    K->>V: outl(1, 0x0514) -> 触发同步 VM-Exit (IoOut)
    V->>V: 刷回 complete_fast_pio_out (%rip += 2) 并暂停其余 vCPU 与块设备线程
    V->>V: 合并 KVM_GET_DIRTY_LOG | VMM_DMA_Dirty 并在采集后原子复位清零
    V->>V: 对照 FreePFN Bitmap 与 ext4 Block Allocation Bitmap 剔除空闲页与已删块
    V->>V: 对所有新解绑或本步标脏的空闲页同步执行 memset(hva, 0, 4096)
    V->>S: commit_step(PagePatch::Write | PagePatch::UnbindZero) + 写入 vms/<sid>.bin
    V->>V: 向共享元数据区写入 32 B getrandom 种子、UTC 时钟与 STEP_FLAG_RESTORED
    V->>K: 恢复 vCPU 运行 (前向步进不发送 vsock TRANSPORT_RESET)
    K->>K: add_vmfork_randomness() 重播 CRNG/vmgenid + do_settimeofday64() 校准真实时间
    E->>K: ioctl(/, FITHAW) 解冻根文件系统
    E-->>D: 200 OK {stdout, stderr, exit_code} (Connection: close)
```

| 对比维度 | 路线 A：`--fs-mode=dax`（默认高性能模式） | 路线 B：`--fs-mode=block`（高兼容模式） |
|---|---|---|
| **虚拟设备与挂载参数** | `virtio-pmem`（`/dev/pmem0`，`rw,noatime,dax=always`），挂载于独立 KVM 脏页追踪内存槽 | `virtio-blk`（`/dev/vda`，`rw,noatime,discard`），挂载于 `StepBlockDirtyTracker` |
| **客户机 Page Cache 膨胀** | **`0 B`**（文件读写直接穿透 `EPT` 访问宿主机文件映射页） | 快照屏障处由 `FIFREEZE` + `drop_caches=3` 主动排空 |
| **跨步大文件热读带宽** | **`5.232 GiB/s`**（跨步热缓存保留，读取 `800 MiB` 仅产生 `4.848 MiB` 元数据增量） | 跨步后需经 `virtio-blk` 从宿主机页缓存重新读入客户机 |
| **已删除临时文件剔除** | `pmem` 槽 `KVM_GET_DIRTY_LOG` 与 `ext4` `Block Allocation Bitmap` 求交 | `StepBlockDirtyTracker` 脏块集与 `ext4` `Block Allocation Bitmap` 求交 |
| **8 路 Fork 根盘共享机制** | 纳入 `SharedMemfdPool` 并受 `UFFDIO_CONTINUE(MODE_WP)` 写保护，零拷贝防读裂变 | 稀疏块克隆独立 `rootfs.ext4` 副本 |
| **沙箱内嵌套 Docker `overlayfs`** | `upperdir` 需额外挂载非 DAX 卷 | **100% 原生透明兼容** |

---

## 4. 状态树存储引擎、物理清零耦合不变量与在线 TRIM 回收

```mermaid
flowchart LR
    subgraph INDEX["3 层 512 叉 CoW Radix Tree (index.bin)"]
        R1["State_1 Root (2 KiB)"]
        R2["State_2 Root (2 KiB, 路径复制)"]
        Z0["nodes[0]: 只读零哨兵节点 (自环 -> ZERO_TOMBSTONE_SLOT = 0)"]
        L2S["共享 L2 节点 (node_refcount = 2)"]
        L1A["State_1 叶子节点 (node_refcount = 1)"]
        L1B["State_2 叶子节点 (node_refcount = 1)"]
    end

    subgraph ARENA["4 KiB 定长槽位存储池 (arena.bin)"]
        S1["Slot 1: 常驻服务堆页 (slot_refcount = 2)"]
        S2["Slot 2: 临时构建页 (删除 State_1 后 refcount 1 -> 0 -> 打洞回收)"]
    end

    R1 --> Z0
    R2 --> Z0
    R1 --> L2S
    R2 --> L2S
    L2S --> L1A
    L2S --> L1B
    L1A --> S1
    L1A --> S2
    L1B --> S1
    L1B -.->|"UnbindZero + HVA memset(0)"| Z0
```

1. **双通道防碰撞去重与按需元数据分离**：
   - `commit_step` 先以 128 位双通道快速指纹过滤已修改页（约 `60 ns`/页），指纹命中时再读取 `old_slot` 执行 `4,096 B` 逐字节精确比对，在零哈希碰撞风险下消除 x86 `EPT` 访问位或自旋锁抖动引发的伪脏页写入。
   - 每个状态的 `MicrovmState` 二进制快照独立存放于 `vms/<state_id>.bin` 并在 `fork` 分支上惰性打开 `StepStore`，使每个派生的子 VMM 进程基础内存开销压缩至约 `5 MiB`。
2. **解绑即物理清零不变量（`A-04`）**：
   - 客户机 Linux 内核释放内存页时仅更新 `vmemmap` 与伙伴分配器空闲链表，不会将物理页字节擦零。
   - 若某页在 `State_1` 为非零槽位 `S2`、在 `State_2` 被释放并解绑为 `ZERO_TOMBSTONE_SLOT (0)`，一旦宿主机内存仍残留旧字节，后续从 `State_3`（仍为空闲 `0`）回退至 `State_2` 时 `diff_states` 因 `0 == 0` 跳过该页就会暴露残留脏数据。
   - 因此 `firecracker-stepvm` 在每次将页解绑为 `0` 或丢弃步内临时脏空闲页时，**同步对 `GuestMemoryMmap` 对应 HVA 执行用户态 `memset(hva, 0, 4096)`**（不使用 `MADV_DONTNEED`，从而完整保留宿主机 `EPT` 页表项），在任意多步回退下保证 `100.00%` 逐字节一致。

---

## 5. 七项内核与虚拟化安全不变量（`A-01` 至 `A-07`）

![stepvm v0.1 vs. E2B Embed — Bare-Metal V1–V4 Benchmark Summary](../../bench/results/charts/v1_v4_vs_e2b.png)

| 编号 | 所属模块 | 风险根因与 `stepvm` 工程不变量 |
|---|---|---|
| **`A-01`** | `kernel/step_pv` | **两阶段 PCP 排空防死锁**：Linux `7.0` 的 `drain_all_pages(NULL)` 内部获取可睡眠互斥锁 `pcpu_drain_mutex`，严禁在 `stop_machine()` 关中断上下文中调用。`step_pv` 先在进程上下文调用 `drain_all_pages(NULL)`，再进入 `stop_machine()` 关中断调用 `drain_local_pages(NULL)` 并扫描伙伴空闲表（实测 `1,000` 次并发压测 `0` 死锁，单次 `< 0.41 ms`）。 |
| **`A-02`** | `kernel/step_pv` | **动态 `max_pfn` 跨越 x86 MMIO 空洞**：`4 GiB` MicroVM 因 `3~4 GiB` PCI/MMIO 空洞横跨 `GPA 0..5 GiB`（`max_pfn = 0x140000`，需 `160 KiB` 位图）。`step_pv` 按运行时 `max_pfn` 动态分配物理连续共享区，并在首部写入 `bitmap_bytes`（VMM 据此推导 `alloc_pages` 并豁免该共享区自身）。 |
| **`A-03`** | `firecracker-stepvm` | **同 `vm_fd` 严格寄存器恢复序与按需 Vsock 重置**：原位 `checkout` 跳过 `set_cpuid2`，严格按 `set_sregs -> set_regs -> set_xcrs -> set_xsave2 -> set_lapic -> set_msrs -> set_mp_state -> set_vcpu_events` 顺序灌回 `vcpu_fd`，强制清零 `kvm_clock_data.flags` 以写入精确 `CLOCK_MONOTONIC`，排空残留 `EventFd`，且**仅在 `checkout`/`load_state` 时**发送 `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET`（前向 `step` 绝不断开活跃 `envd` 连接）。 |
| **`A-04`** | `firecracker-stepvm` + `step-store` | **零墓碑槽与 HVA 物理零页强耦合**：任何记录为 `ZERO_TOMBSTONE_SLOT (0)` 的客户机物理页，其宿主机 HVA 必须同步清零为物理全零页；`step-fuzz` 铁笼压测在每步校验零页金丝雀，`1,000 / 1,000` 次操作零损坏。 |
| **`A-05`** | `kernel/step_pv` | **同步熵池重播与双时钟分离**：从端口 `0x0514` 恢复执行后、返回用户态前，`step_pv` 同步调用 `add_vmfork_randomness()` 注入宿主机 32 字节真随机种子（触发 CRNG 世代递增与 `vmgenid` 通知），并通过 `do_settimeofday64()` 将 `CLOCK_REALTIME` 对齐真实世界 UTC 时间，而 `CLOCK_MONOTONIC` 精确回拨至目标快照时刻。 |
| **`A-06`** | `crates/uffd-forkd` | **三模式 `MAP_PRIVATE` `shmem` 注册**：`uffd-forkd` 直接调用 `SYS_userfaultfd` 协商 `PAGEFAULT_FLAG_WP | MISSING_SHMEM | MINOR_SHMEM | WP_HUGETLBFS_SHMEM`（显式禁用 `WP_ASYNC`）；子分支以 `MAP_PRIVATE` 映射共享 `memfd`，读缺页经 `UFFDIO_CONTINUE(MODE_WP)` 零拷贝放行，写缺页经 `UFFDIO_WRITEPROTECT(0)` 交由内核 `do_wp_page()` 分裂私有 `4 KiB` 页。 |
| **`A-07`** | `step-daemon` + `firecracker-stepvm` | **拦截 Linux `7.0` KVM `async_pf(FOLL_WRITE)` 与 `DAX` 机会性写探测导致的读时复制退化**：实测发现 Linux `7.0` 内核 `virt/kvm/async_pf.c:67`（`async_pf_execute`）对客户机**只读缺页**同样硬编码传入 `FOLL_WRITE`，且 `arch/x86/kvm/x86.c:13934`（`kvm_can_do_async_pf`）要求**同时**启用 `KVM_CAP_X86_DISABLE_EXITS`（`KVM_X86_DISABLE_EXITS_HLT`）**且**关闭 `MSR_KVM_ASYNC_PF_EN`（`no-kvmapf`）才彻底停用异步缺页；此外未受 `userfaultfd` 写保护的 `MAP_PRIVATE` `pmem` 文件映射也会被 KVM `hva_to_pfn` 机会性 `FOLL_WRITE` 触发读时复制。`stepvm` 同时关闭上述两项 KVM 异步缺页开关，并将客户机 RAM 与 `virtio-pmem` DAX 区统一纳入 `SharedMemfdPool` 受 `UFFDIO_CONTINUE(MODE_WP)` 保护，使 8 分支并发全量读取 `8 x 1.5 GiB = 12 GiB` 内存时实现 **100% 物理页共享（零额外读 CoW）**。 |

---

## 6. 裸金属真机评测全量数据（`G1`–`G4` 与 `V1`–`V4`）

### 6.1 测试硬件与基础环境

| 环境项 | 实测配置 |
|---|---|
| **宿主机内核与架构** | `Linux 7.0.0-30-generic #30-Ubuntu SMP PREEMPT_DYNAMIC x86_64`（16 逻辑 CPU，裸金属 `/dev/kvm`） |
| **客户机内核与虚拟配置** | Linux `7.0.0`（`CONFIG_STEP_PV=y`），`4 vCPU`，`4,096 MiB` RAM，`4 GiB`（`4,096 MiB`）稀疏 `ext4` 根盘 |
| **OCI 基础镜像预热耗时** | `python:3.12-slim` -> `State_0`：`--fs-mode=block` 为 **`2.553 s`**，`--fs-mode=dax` 为 **`2.946 s`** |

### 6.2 `V1`–`V4` 四大核心门禁与 E2B Embed 逐项对比

| 门禁 | 指标项 | 通过门限 | E2B Embed 实测基线 | `stepvm` v0.1 实测值 | 结论 |
|---|---|---|---|---|---|
| **`V1`** | 瞬态重负载步（`300 MiB` 写删 + `500 MiB` 退出堆 + `800 MiB` 读文件）落盘量 | 过滤全部瞬态垃圾 | `2,201.59 MiB` | **`131.480 MiB`**（`1.6 GiB` 瞬态页全部剔除） | 通过 |
| **`V1`** | 常驻 `1,571.6 MiB` `state_svc` 下后续轻量 `echo` 步落盘体积（P50 / Min） | `< 5.0 MiB` | `2,201.59 MiB` | **`3.770 MiB` P50**（Min `3.105 MiB`） | **通过（缩小 `584x`）** |
| **`V1`** | 后续轻量 `echo` 步快照暂停延迟 `pause_ms`（P50 / Min） | `< 10.0 ms` | `6,258.72 ms` | **`5.062 ms` P50**（Min `4.837 ms`） | **通过（提速 `1,236x`）** |
| **`V2`** | 100 步前向步进快照暂停延迟 `forward_pause_ms`（P50 / P95 / P99） | 毫秒级在线提交 | `6,258.72 ms` | **`9.727 ms` / `13.489 ms` / `19.555 ms`** | 通过 |
| **`V2`** | 20 次随机历史状态原位回退延迟 `checkout_ms`（P50 / Min / P95） | P50 `< 15.0 ms` | `222.16 ms` P50 / `682.43 ms` P95 | **`12.999 ms` P50**（Min `5.096 ms`，P95 `32.031 ms`，P50 差异页 `15,405` 页 = `60.18 MiB`） | **通过（提速 `17.1x`）** |
| **`V2`** | 20 次回退 + 100 次分支续跑状态保真度（`fs`/`svc`/`shm`/恒定 PID/新随机熵） | `100%` 精确匹配 | 新起 VM 进程，宿主机 PID 改变 | **`20/20` 哈希全中，客户机 `svc_pid=618` 与宿主机 `fc_pid=1681220` 恒定不变，`20/20` 随机熵唯一** | **通过（100%）** |
| **`V3`** | 连续 100 步写入（累计 `991.598 MiB`）存储放大率（物理块 + 索引 / 有效增量） | `< 1.30x` | `13.88x` | **`1.0257x`**（`arena.bin` 物理增长 `991.598 MiB`，`index.bin` 增长 `25.50 MiB`） | **通过（降低 `13.5x`）** |
| **`V3`** | 删除 90 / 100 个中间快照后宿主机 NVMe 物理空间回收率 | `> 90.0%` | `0.0%`（跨代引用锁死） | **`99.98%`** 死亡槽位物理回收（释放 `188,944` 个槽位 = **`737.922 MiB`** 物理块） | **通过（99.98%）** |
| **`V3`** | 物理打洞 GC 后深度 10 / 50 / 100 快照回退延迟与完整性 | `100%` SHA-256 完整 | 不支持中间删除 | **`16.656 ms` / `9.029 ms` / `9.806 ms`**（全部 SHA-256 校验通过） | **通过** |
| **`V4`** | `--fs-mode=dax` 跨步连续读取 `800 MiB` 文件吞吐量与快照体积 | 无 `drop_caches` 惩罚 | 不支持 DAX | **`5.232 GiB/s` P50**（快照体积 **`4.848 MiB`**，暂停 **`6.131 ms`**） | **通过** |
| **`V4`** | `1.5 GiB` 常驻沙箱 8 路并发 `fork(count=8)` 端到端耗时 | 亚秒级并发派生 | `785.05 ms` | **`422.57 ms`**（平均 `52.82 ms` / 实例） | **通过（提速 `1.86x`）** |
| **`V4`** | 8 分支各写入 `50 MiB`（共 `400 MiB`）后新增宿主机物理内存 PSS | `< 600.0 MiB` | `3,468.0 MiB` HugePages | 按需总新增 **`579.57 MiB`**；并发扫描 `8 x 1.5 GiB = 12 GiB` 后相对单份共享池增量 **`566.95 MiB`**（8 实例总 PSS `2,118.76 MiB`） | **通过（降低 `6.0x`）** |
