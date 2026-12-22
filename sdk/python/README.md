# `stepvm` Python SDK

Zero-dependency Python 3.10+ client (`Sandbox` and `AsyncSandbox`) for the [`stepvm`](https://github.com/zegging/stepvm) step-level MicroVM snapshot, in-place rollback, and zero-copy parallel branching sandbox engine.

## Quickstart

```python
from stepvm import Sandbox

with Sandbox.create(image="python:3.12-slim", fs_mode="dax", vcpus=4, mem_mib=4096) as sbx:
    s1 = sbx.step("echo 'v1' > /work/state.txt")
    s2 = sbx.step("rm -f /work/state.txt")

    # Same-vm_fd in-place rollback (~13 ms P50)
    sbx.checkout(s1.state_id)

    # Zero-copy 8-way parallel fork via SharedMemfdPool + UFFDIO_CONTINUE
    branches = sbx.fork(count=8)
    for b in branches:
        b.close()
```

See the root [README](https://github.com/zegging/stepvm#readme) for full architecture and benchmark documentation.
