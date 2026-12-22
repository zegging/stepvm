# `stepvm` — 面向 AI Agent 的毫秒级步进快照、原位回退与零拷贝并行分支 MicroVM 沙箱

[English](./README.md) | [架构与真机评测深度报告](./docs/zh-CN/architecture-and-benchmarks.md) | [Architecture Specification (EN)](./docs/architecture.md)

`stepvm` 是面向有状态 AI Agent（思维树代码搜索、强化学习 Rollout、投机式工具调用与交互式调试）构建的 Linux KVM 硬件级隔离 MicroVM 沙箱引擎。每次执行 `step(cmd)` 时，系统在 **`~5–9 ms`** 内自动生成 `4 KiB` 粒度的内存与文件系统增量快照；回退时在**同一个 `vm_fd` 与宿主机 VMM 进程内**以 **`13.0 ms` P50** 完成 `4 GiB` 沙箱的原位差分重置（沙箱内常驻服务进程不断连、不重启）；删除历史快照时通过 `FALLOC_FL_PUNCH_HOLE` 在线回收 **`99.98%`** 的死亡物理块；并支持在 **`422.6 ms`** 内基于共享 `memfd`（`UFFDIO_CONTINUE`）并行派生 **8 个独立 MicroVM 分支**，在每分支各自写入 `50 MiB` 私有脏数据（共 `400 MiB` 业务写入）后，8 个分支合计仅增加 **`579.6 MiB`** 宿主机物理内存（PSS）。

![stepvm v0.1 vs. E2B Embed — Bare-Metal V1–V4 Benchmark Summary](./bench/results/charts/v1_v4_vs_e2b.png)

---

## 1. 真机基准测试总览（`stepvm` v0.1 对比 E2B Embed）

所有数据均在裸金属 `/dev/kvm` 主机（`Linux 7.0.0-30-generic x86_64`，16 逻辑核，NVMe `ext4`，`python:3.12-slim` OCI 根文件系统，`4 vCPU`，`4 GiB` 客户机内存）上实测。完整原始数据见 [`bench/results/v1_v4_summary.json`](./bench/results/v1_v4_summary.json)。

| 验收门禁 | 负载场景（`4 vCPU`、`4 GiB` MicroVM） | E2B Embed 基线 | `stepvm` v0.1 实测 | 提升幅度 |
|---|---|---|---|---|
| **`V1` 单步快照代价** | 常驻 `1.5 GiB` `state_svc` + `300 MiB` 写盘 + `500 MiB` 已退出编译堆 + `800 MiB` 读大文件 -> 后续轻量 `echo` 步（`--fs-mode=block`） | `2,201.59 MiB` 落盘 / `6,258.72 ms` 暂停 | **`3.770 MiB`** 落盘 P50 / **`5.062 ms`** 暂停 P50 | **体积缩小 `584x` / 速度提升 `1,236x`** |
| **`V2` 原位差分回退** | 单实例连续 100 步混合负载 + 随机抽取 20 个历史状态 `checkout` x 各续跑 5 步（`--fs-mode=dax`） | `222.16 ms` P50（`682.43 ms` P95，需拉起新 VM） | **`12.999 ms`** P50（`32.031 ms` P95，**`fc_pid` 与 `svc_pid` 恒定不变**，`100%` SHA-256 一致） | **P50 提速 `17.1x`** |
| **`V3` 存储放大与 GC** | 连续 100 步写入（累计有效增量 `991.60 MiB`）-> 随机/间隔删除 90 个中间快照 | `13.88x` 存储放大 / `0.0%` 物理回收 | **`1.0257x`** 存储放大 / **`99.98%`** 死亡槽位物理回收（释放 `737.92 MiB` NVMe 块） | **放大率降低 `13.5x` + 在线 TRIM** |
| **`V4` DAX 热读与 8 路 Fork** | 跨步 `800 MiB` 文件热读 + `1.5 GiB` 常驻沙箱 8 路并发 `fork(count=8)` + 每分支写入 `50 MiB` | `3,468.0 MiB` HugePages（`785.05 ms`） | **`5.232 GiB/s`** DAX 热读（快照 `4.848 MiB`）；按需新增 PSS **`579.57 MiB`** / 12 GiB 全扫后增量 **`566.95 MiB`**（Fork 耗时 `422.57 ms`） | **物理内存增量降低 `6.0x`** |
| **`G3` 铁笼随机差分压测** | 真实 `/dev/kvm` 上 `1,000` 次随机 `step` / `checkout` / `fork`（`500 block + 500 dax`） | 不适用 | **`1,000 / 1,000`（`100.00%` SHA-256 吻合，`0` 零页金丝雀损坏，`dax` 回退 P50 `2.12 ms`）** | 逐字节严格一致 |

---

## 2. 系统架构概览

```mermaid
flowchart TB
    SDK["CLI (stepvm) 与零依赖 Python SDK (Sandbox / AsyncSandbox)"]
    DAEMON["step-daemon (HTTP/JSON 控制面、OCI -> State_0 预热构建器、独立 netns/TAP)"]
    STORE["step-store (3 层 512 叉写时复制基数树 + 4 KiB 定长槽位存储池 + 打洞回收)"]
    FORKD["uffd-forkd (共享 memfd 页池 + MAP_PRIVATE + UFFDIO_CONTINUE MODE_WP)"]
    FC["firecracker-stepvm (PIO 0x0510/0x0514 陷入、双脏位图与空闲页过滤、同 vm_fd 原位回退)"]
    GUEST["Linux 7.0 客户机内核 (CONFIG_STEP_PV=y、空闲物理页号位图、CRNG/vmgenid 重播) + 定制 envd"]

    SDK <-->|"HTTP / JSON"| DAEMON
    DAEMON <-->|"UDS HTTP"| FC
    DAEMON <-->|"virtio-vsock (:49983)"| GUEST
    DAEMON <--> FORKD
    FC <--> STORE
    FORKD <--> STORE
    GUEST <-->|"PIO 0x0510/0x0514 + 协同共享元数据区"| FC
```

### 五大核心技术机制

1. **客户机协同 `FreePFN` 与 `ext4` 块分配位图双重过滤（`kernel/step_pv` + `firecracker-stepvm`）**：
   - 每步命令结束后，客户机 `envd` 冻结根文件系统（`FIFREEZE`）并调用 `ioctl(/dev/step_pv, STEP_IOC_SNAPSHOT)`。
   - `step_pv` 执行两阶段每 CPU 页集（`PCP`）排空（先在进程上下文执行 `drain_all_pages(NULL)`，再在 `stop_machine()` 关中断屏障内排空本地 `PCP` 并遍历伙伴分配器 `free_area`），生成覆盖高地址 MMIO 空洞的动态 `FreePFN Bitmap`，随后通过端口 `0x0514` 触发同步 `VM-Exit`。
   - 宿主机 `firecracker-stepvm` 将 `KVM_GET_DIRTY_LOG | VMM_DMA_Dirty` 与 `FreePFN Bitmap` 及 `ext4` 块分配位图求交过滤，剔除已退出的 `500 MiB` 编译临时堆与已删除的 `300 MiB` 临时归档，并对解绑空闲页同步执行宿主机用户态 `memset(hva, 0, 4096)`，在不销毁 `EPT` 页表的前提下严格维持零墓碑槽不变量。
2. **双文件系统模式（默认 `--fs-mode=dax`，兼容 `--fs-mode=block`）**：
   - **路线 A（`--fs-mode=dax`）**：通过 `virtio-pmem`（`-o dax=always`）将 `rootfs.ext4` 直接映射入开启脏页追踪的 KVM 内存槽，彻底消除客户机页缓存（`0 B` Page Cache），跨步热读带宽达 **`5.23 GiB/s`**。
   - **路线 B（`--fs-mode=block`）**：通过 `virtio-blk`（`-o discard`）配合快照屏障处的 `FIFREEZE` + `drop_caches=3`，原生兼容沙箱内嵌套 Docker `overlayfs`。
3. **3 层 512 叉写时复制基数树与 `4 KiB` 定长槽位存储池（`crates/step-store`）**：
   - 采用 `2 KiB` 定长基数树节点（`nodes[0]` 为只读零哨兵节点）与 `u32` 引用计数管理 `512 GiB` 地址空间。
   - 删除任意未锁定历史快照时，引用计数归零的数据槽自动合并连续区间并调用 `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)` 向宿主机 NVMe 发起物理打洞回收。
4. **同 `vm_fd` 原位差分重置（`checkout`）**：
   - 利用基数树 `1 GiB` / `2 MiB` 子树剪枝在 `O(|Delta|)` 时间内求取精确差异页集，通过 `std::thread::scope` 双线程并发回写客户机内存与磁盘（`1 MiB` 合批 `pread64` + 零拷贝 `pwritev`），在原进程内重置 vCPU 寄存器、时钟与 VirtIO 队列，注入全新 32 字节随机数种子与 UTC 真实时钟后恢复运行，全程保留未改动页的 `EPT` 硬件映射。
5. **零拷贝并行分支派生（`crates/uffd-forkd`）**：
   - 单个共享 `memfd` 页池同时承载客户机 RAM 与 `virtio-pmem` DAX 区，各子 VMM 以 `MAP_PRIVATE` 映射并由 `UFFDIO_CONTINUE(UFFDIO_CONTINUE_MODE_WP)` 零拷贝共享只读页；同时关闭 Linux `7.0` KVM 异步缺页（`no-kvmapf` + `KVM_X86_DISABLE_EXITS_HLT`），杜绝 `async_pf_execute(FOLL_WRITE)` 在客户机只读扫描时误触发写时复制。

---

## 3. 仓库结构与开源许可证物理隔离

所有宿主机用户态组件（`crates/*`、`sdk/python`、`patches/firecracker`、`patches/envd`、`bench/*`）均采用 **`Apache-2.0`** 许可证开源；客户机内核驱动物理隔离在 [`kernel/step_pv/`](./kernel/step_pv) 目录下，采用 **`GPL-2.0-only`** 许可证，两者仅通过硬件端口 `0x0510` / `0x0514` 与协同共享元数据区 ABI 通信。

---

## 4. 快速上手

### 4.1 环境要求与一键构建

需 Linux `x86_64` 主机（开启 `/dev/kvm` 与 `userfaultfd`），安装 Rust `1.89+`、Go `1.23+`、Python `3.10+`、`e2fsprogs`（`mkfs.ext4`）与 `docker`。

```bash
# 编译 Linux 7.0 客户机内核 vmlinux、定制 envd、firecracker-stepvm 及全部 Rust 组件至 dist/
make build-all

# 启动宿主机守护进程 step-daemon（默认监听 http://127.0.0.1:7654）
./dist/step-daemon --listen 127.0.0.1:7654 --data-dir /var/tmp/stepvm
```

### 4.2 命令行工具（`stepvm`）

```bash
# 1. 从任意 OCI 镜像烘焙预热基线快照 State_0（约 2.9 s）
./dist/stepvm image-build python:3.12-slim --name py312 --fs-mode dax

# 2. 基于预热模板创建 4 vCPU / 4 GiB 沙箱
./dist/stepvm create --image py312 --fs-mode dax --vcpus 4 --mem-mib 4096

# 3. 步进执行命令（每步在 ~5-9 ms 内自动生成增量 StateID）
./dist/stepvm step sbx-<id> "echo 'v1' > /work/app.py"
./dist/stepvm step sbx-<id> "echo 'broken' > /work/app.py"

# 4. 在同一 vm_fd 上 ~13 ms 原位回退至历史步骤（常驻进程不中断！）
./dist/stepvm checkout sbx-<id> 2

# 5. 一键零拷贝派生 8 个并行探索分支
./dist/stepvm fork sbx-<id> --count 8

# 6. 销毁沙箱并回收独立网络命名空间
./dist/stepvm destroy sbx-<id>
```

### 4.3 Python SDK（`Sandbox` 与 `AsyncSandbox`）

```python
import sys
sys.path.insert(0, "sdk/python/src")
from stepvm import Sandbox

with Sandbox.create(image="python:3.12-slim", fs_mode="dax", vcpus=4, mem_mib=4096) as sbx:
    s1 = sbx.step("python3 -c \"open('/work/plan.txt', 'w').write('candidate A')\"")
    print(f"提交 State {s1.state_id}: saved={s1.saved_bytes / 1048576:.2f} MiB, pause={s1.pause_ms:.2f} ms")

    s2 = sbx.step("rm -f /work/plan.txt")

    # 同 vm_fd 毫秒级原位回退至 s1.state_id
    chk = sbx.checkout(s1.state_id)
    print(f"原位回退至 State {chk.state_id}，耗时 {chk.checkout_ms:.2f} ms")

    # 零拷贝并行派生 8 个分支执行投机搜索
    branches = sbx.fork(count=8)
    try:
        out, _, _ = branches[0].exec_nosnap("cat /work/plan.txt")
        assert out.strip() == "candidate A"
    finally:
        for b in branches:
            b.close()
```

---

## 5. 复现全部验证与基准测试

```bash
# 运行核心单元测试（含 500 MiB 打洞回收与 8 路 UFFDIO_CONTINUE 写时复制测试）
make test-unit

# 运行 1,000 次真实 /dev/kvm 随机步进与回退 SHA-256 铁笼校验（500 block + 500 dax）
./dist/step-fuzz --ops-per-mode 500 --mode both

# 运行 V1-V4 全量真机基准测试并生成对比图表
python3 -u bench/run_v1_v4.py
python3 bench/plot_results.py
```

---

## 6. 开源许可

- 用户态核心库、守护进程、CLI、Python SDK、评测套件与补丁集：**Apache License 2.0**（[`LICENSE`](./LICENSE)）。
- 物理隔离的 Linux 客户机内核驱动（`kernel/step_pv/`）：**GNU General Public License v2.0 only**（[`kernel/LICENSE.GPL-2.0`](./kernel/LICENSE.GPL-2.0)）。
