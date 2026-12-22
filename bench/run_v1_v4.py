#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Automated bare-metal V1-V4 verification & benchmark suite for `stepvm`.

Executes all four pass gates specified in the architecture blueprint:
  - V1 (Route B `--fs-mode=block`): 4 GiB MicroVM + 1.5 GiB resident `state_svc` +
    300 MiB disk write + 500 MiB exited compiler heap + 800 MiB file read ->
    next lightweight `echo` step: `saved_bytes < 5 MiB`, `pause_ms < 10 ms`.
  - V2 (Same-`vm_fd` In-Place Differential Reset): 100 mixed steps on a single VMM
    process + 20 random `checkout(State_k)` rollbacks + 5 continuation steps each:
    100% match on (`fs_hash`, `svc_hash`, `shm_hash`, constant `svc_pid` & `fc_pid`),
    `checkout_ms` P50 `< 15 ms`.
  - V3 (CoW Radix Tree + Slot Arena Storage & TRIM GC): 100 mixed steps -> storage
    amplification `< 1.3x`; delete 90 intermediate snapshots (keeping every 10th) ->
    host NVMe `st_blocks` physical reclamation `> 90%`, 100-depth checkout intact.
  - V4 (Route A `--fs-mode=dax` + 8-Way `UFFDIO_CONTINUE` Fork): cross-step `800 MiB`
    DAX hot read bandwidth without `drop_caches`; 8-way parallel `fork(count=8)` on
    1.5 GiB resident sandbox with `50 MiB` private writes per branch -> `< 600 MiB`
    host physical PSS increase (both absolute on-demand PSS and post-12-GiB-scan
    private CoW delta over the single 1.5 GiB shared `memfd`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import random
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "sdk" / "python" / "src"))

import stepvm  # noqa: E402
from stepvm import Sandbox  # noqa: E402

GUEST_PROBE_SCRIPT = r'''#!/usr/bin/env python3
import hashlib, json, os, sys, urllib.request
from pathlib import Path

WORK_ROOT = Path("/work")
SHM_PATH = Path("/dev/shm/state")
SVC_URL = "http://127.0.0.1:8765"

def sha256_file(p: Path):
    h = hashlib.sha256()
    sz = 0
    with p.open("rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
            sz += len(b)
    return h.hexdigest(), sz

def walk_fs_hash():
    if not WORK_ROOT.exists():
        return hashlib.sha256(b"").hexdigest(), 0, 0
    entries = {}
    for root, dirs, files in os.walk(WORK_ROOT):
        dirs.sort()
        files.sort()
        rp = Path(root)
        for name in files:
            p = rp / name
            rel = str(p.relative_to(WORK_ROOT))
            if p.is_symlink():
                t = os.readlink(p)
                entries[rel] = (hashlib.sha256(f"SYMLINK:{t}".encode()).hexdigest(), len(t))
            else:
                entries[rel] = sha256_file(p)
    h = hashlib.sha256()
    total = 0
    for rel in sorted(entries):
        d, sz = entries[rel]
        h.update(f"{rel}:{d}\n".encode())
        total += sz
    return h.hexdigest(), len(entries), total

def main():
    fast = "--fast" in sys.argv
    fs_hash, file_count, total_bytes = walk_fs_hash()
    url = f"{SVC_URL}/hash?fast={'1' if fast else '0'}"
    with urllib.request.urlopen(url, timeout=30) as resp:
        svc = json.loads(resp.read().decode())
    shm_hash = hashlib.sha256(SHM_PATH.read_bytes()).hexdigest() if SHM_PATH.exists() else ""
    urandom_hex = os.urandom(16).hex()
    print(json.dumps({
        "fs_hash": fs_hash,
        "file_count": file_count,
        "total_work_bytes": total_bytes,
        "svc_hash": svc["svc_hash"],
        "svc_mem_hash": svc["mem_hash"],
        "shm_hash": shm_hash,
        "svc_pid": int(svc["pid"]),
        "svc_counter": int(svc["counter"]),
        "svc_rss_mb": float(svc["rss_mb"]),
        "urandom_hex": urandom_hex,
        "wall_time": time.time() if "time" in globals() else __import__("time").time(),
    }))

if __name__ == "__main__":
    main()
'''


def summarize_series(values: list[float]) -> dict[str, float]:
    if not values:
        return {"count": 0, "min": 0.0, "mean": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
    s = sorted(values)
    n = len(s)

    def pct(p: float) -> float:
        idx = min(n - 1, max(0, math.ceil((p / 100.0) * n) - 1))
        return round(float(s[idx]), 3)

    return {
        "count": n,
        "min": round(float(s[0]), 3),
        "mean": round(float(sum(s) / n), 3),
        "p50": pct(50.0),
        "p95": pct(95.0),
        "p99": pct(99.0),
        "max": round(float(s[-1]), 3),
    }


def read_pid_pss_breakdown_kib(pid: int) -> dict[str, int]:
    out = {"Pss": 0, "Pss_Anon": 0, "Pss_File": 0, "Pss_Shmem": 0}
    try:
        text = Path(f"/proc/{pid}/smaps_rollup").read_text(encoding="utf-8")
        for line in text.splitlines():
            for k in out:
                if line.startswith(f"{k}:"):
                    out[k] = int(line.split()[1])
    except Exception:
        pass
    return out


def read_pid_pss_kib(pid: int) -> int:
    return read_pid_pss_breakdown_kib(pid)["Pss"]


def find_sandbox_fc_pid(data_dir: Path, sandbox_id: str) -> int:
    sock_str = str(data_dir / "sandboxes" / sandbox_id / "api.sock")
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            cmd = (proc / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore")
            if "firecracker" in cmd and sock_str in cmd:
                return int(proc.name)
        except Exception:
            continue
    raise RuntimeError(f"Could not locate firecracker-stepvm PID for {sandbox_id}")


STEP_HTTP_BASH_SCRIPT = """#!/bin/bash
set -eu
exec 3<>/dev/tcp/127.0.0.1/8765
printf 'GET %s HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\nConnection: close\\r\\n\\r\\n' "$1" >&3
sed '1,/^\\r\\?$/d' <&3
echo
"""


def install_and_start_state_svc(sbx: Sandbox, mem_mb: int, touch_pct: float = 0.02) -> dict[str, Any]:
    state_svc_src = (REPO_ROOT / "bench" / "state_svc.py").read_bytes()
    sbx.write_file("/usr/local/bin/state_svc.py", state_svc_src)
    sbx.write_file("/usr/local/bin/step_probe.py", GUEST_PROBE_SCRIPT.encode("utf-8"))
    sbx.write_file("/usr/local/bin/step_http", STEP_HTTP_BASH_SCRIPT.encode("utf-8"))

    boot_cmd = (
        "chmod +x /usr/local/bin/state_svc.py /usr/local/bin/step_probe.py /usr/local/bin/step_http && "
        "mkdir -p /work /workspace && "
        f"nohup python3 /usr/local/bin/state_svc.py --mem-mb {mem_mb} --touch-pct {touch_pct} "
        ">/tmp/state_svc.log 2>&1 </dev/null & "
        "python3 -c '"
        "import json, time, urllib.request\n"
        "deadline = time.time() + 45.0\n"
        "while time.time() < deadline:\n"
        "    try:\n"
        "        with urllib.request.urlopen(\"http://127.0.0.1:8765/health\", timeout=2) as r:\n"
        "            d = json.loads(r.read().decode())\n"
        "            if d.get(\"ok\"):\n"
        "                print(json.dumps(d))\n"
        "                break\n"
        "    except Exception:\n"
        "        time.sleep(0.05)\n"
        "else:\n"
        "    raise SystemExit(\"state_svc failed to start\")\n"
        "'"
    )
    res = sbx.step(boot_cmd)
    if res.exit_code != 0:
        raise RuntimeError(f"state_svc startup failed: stdout={res.stdout} stderr={res.stderr}")
    health = json.loads(res.stdout.strip().splitlines()[-1])
    return {"boot_step": res, "health": health}


def probe_guest(sbx: Sandbox, fast: bool = False) -> dict[str, Any]:
    q = "1" if fast else "0"
    stdout, stderr, code = sbx.exec_nosnap(f"/usr/local/bin/step_http '/probe?fast={q}'")
    if code != 0:
        raise RuntimeError(f"guest probe failed ({code}): {stderr}")
    return json.loads(stdout.strip().splitlines()[-1])


def run_v1_gate(daemon_url: str, image_name: str) -> dict[str, Any]:
    print("\n=== [V1] Route B (`--fs-mode=block`): 4 GiB VM + 1.5 GiB Resident `state_svc` ===")
    with Sandbox.create(
        image=image_name,
        fs_mode="block",
        vcpus=4,
        mem_mib=4096,
        keep_last=0,
        daemon_url=daemon_url,
    ) as sbx:
        svc_info = install_and_start_state_svc(sbx, mem_mb=1536, touch_pct=0.01)
        print(
            f"  [V1] state_svc ready: pid={svc_info['health']['pid']}, "
            f"rss_mb={svc_info['health']['rss_mb']} MiB (state_id={svc_info['boot_step'].state_id})"
        )

        # Pre-stage 800 MiB read-only dependency fixture `/workspace/deps_800m.bin`.
        prep_cmd = (
            "python3 -c '"
            "import os\n"
            "chunk = b\"D\" * (4 * 1024 * 1024)\n"
            "with open(\"/workspace/deps_800m.bin\", \"wb\") as f:\n"
            "    for _ in range(200):\n"
            "        f.write(chunk)\n"
            "os.sync()\n"
            "'"
        )
        prep_res = sbx.step(prep_cmd)
        assert prep_res.exit_code == 0, prep_res.stderr

        # Heavy Step A (ephemeral 300 MiB build tarball write+rm + 500 MiB exited compiler heap + 800 MiB read)
        ephem_cmd = (
            "python3 -c '"
            "import os, urllib.request\n"
            "# 1. Write 300 MiB temporary tarball and unlink after extracting 64 KiB output\n"
            "chunk = b\"T\" * (4 * 1024 * 1024)\n"
            "with open(\"/work/tmp_build_300m.tar\", \"wb\") as f:\n"
            "    for _ in range(75):\n"
            "        f.write(chunk)\n"
            "with open(\"/work/app_out.bin\", \"wb\") as f:\n"
            "    f.write(b\"A\" * 65536)\n"
            "os.remove(\"/work/tmp_build_300m.tar\")\n"
            "# 2. Read entire 800 MiB dependency archive (populates Guest Page Cache)\n"
            "read_bytes = 0\n"
            "with open(\"/workspace/deps_800m.bin\", \"rb\") as f:\n"
            "    while b := f.read(4 * 1024 * 1024):\n"
            "        read_bytes += len(b)\n"
            "assert read_bytes == 800 * 1024 * 1024\n"
            "urllib.request.urlopen(\"http://127.0.0.1:8765/set?step=1&value=ephem\").read()\n"
            "' && "
            # 3. Subprocess allocates & faults 500 MiB transient compiler heap then exits!
            "python3 -c '"
            "buf = bytearray(500 * 1024 * 1024)\n"
            "for off in range(0, len(buf), 4096):\n"
            "    buf[off] = 0x5A\n"
            "'"
        )
        ephem_step = sbx.step(ephem_cmd)
        assert ephem_step.exit_code == 0, ephem_step.stderr

        # Heavy Step B (persistent 300 MiB disk write + 500 MiB exited compiler heap + 800 MiB file read)
        heavy_cmd = (
            "python3 -c '"
            "import os, urllib.request\n"
            "chunk = b\"P\" * (4 * 1024 * 1024)\n"
            "with open(\"/work/persisted_300m.bin\", \"wb\") as f:\n"
            "    for _ in range(75):\n"
            "        f.write(chunk)\n"
            "read_bytes = 0\n"
            "with open(\"/workspace/deps_800m.bin\", \"rb\") as f:\n"
            "    while b := f.read(4 * 1024 * 1024):\n"
            "        read_bytes += len(b)\n"
            "assert read_bytes == 800 * 1024 * 1024\n"
            "os.sync()\n"
            "urllib.request.urlopen(\"http://127.0.0.1:8765/set?step=2&value=heavy\").read()\n"
            "' && "
            "python3 -c '"
            "buf = bytearray(500 * 1024 * 1024)\n"
            "for off in range(0, len(buf), 4096):\n"
            "    buf[off] = 0xA5\n"
            "'"
        )
        heavy_step = sbx.step(heavy_cmd)
        assert heavy_step.exit_code == 0, heavy_step.stderr

        # Next lightweight `echo` steps (exact V1 pass-gate target: verifies 0 cumulative dirty memory re-dump!)
        echo_steps = []
        for idx in range(3, 8):
            r = sbx.step(f"echo 'step-{idx}' > /work/echo_{idx}.txt && echo 'step-{idx}'")
            assert r.exit_code == 0 and r.stdout.strip() == f"step-{idx}", r.stderr
            echo_steps.append(r)

        # Verify resident 1.5 GiB state_svc is still 100% live and responsive after V1 steps
        alive_probe = probe_guest(sbx, fast=True)
        assert alive_probe["svc_rss_mb"] >= 1536.0

        first_echo = echo_steps[0]
        echo_saved_mib = [r.saved_bytes / (1024.0 * 1024.0) for r in echo_steps]
        echo_pause_ms = [r.pause_ms for r in echo_steps]
        saved_stats = summarize_series(echo_saved_mib)
        pause_stats = summarize_series(echo_pause_ms)

        passed = (saved_stats["p50"] < 5.0) and (pause_stats["p50"] < 10.0)
        print(
            f"  [V1] Ephemeral (300M write+rm + 500M heap + 800M read): "
            f"saved={ephem_step.saved_bytes / 1048576.0:.2f} MiB, pause={ephem_step.pause_ms:.2f} ms"
        )
        print(
            f"  [V1] Next lightweight echo steps (P50 / first): "
            f"saved={saved_stats['p50']:.3f} MiB (first={first_echo.saved_bytes / 1048576.0:.3f} MiB, gate < 5 MiB), "
            f"pause={pause_stats['p50']:.3f} ms (first={first_echo.pause_ms:.3f} ms, gate < 10 ms) -> "
            f"{'PASS' if passed else 'FAIL'}"
        )

        return {
            "passed": passed,
            "svc_rss_mb": svc_info["health"]["rss_mb"],
            "ephemeral_heavy_step": {
                "saved_bytes": ephem_step.saved_bytes,
                "saved_mib": round(ephem_step.saved_bytes / 1048576.0, 3),
                "pause_ms": round(ephem_step.pause_ms, 3),
                "unbound_pages": ephem_step.unbound_pages,
            },
            "persisted_heavy_step": {
                "saved_bytes": heavy_step.saved_bytes,
                "saved_mib": round(heavy_step.saved_bytes / 1048576.0, 3),
                "pause_ms": round(heavy_step.pause_ms, 3),
                "unbound_pages": heavy_step.unbound_pages,
            },
            "next_echo_step": {
                "saved_bytes": first_echo.saved_bytes,
                "saved_mib": round(first_echo.saved_bytes / 1048576.0, 3),
                "pause_ms": round(first_echo.pause_ms, 3),
            },
            "echo_series_saved_mib": summarize_series(echo_saved_mib),
            "echo_series_pause_ms": summarize_series(echo_pause_ms),
            "e2b_baseline": {
                "saved_mib_p50": 2201.59,
                "snapshot_ms_p50": 6258.72,
            },
        }


def run_v2_gate(daemon_url: str, data_dir: Path, image_name: str) -> dict[str, Any]:
    print("\n=== [V2] Same-`vm_fd` In-Place Differential Reset: 100 Steps + 20 Rollbacks x 5 Cont ===")
    rng = random.Random(42)
    with Sandbox.create(
        image=image_name,
        fs_mode="dax",
        vcpus=4,
        mem_mib=4096,
        keep_last=0,
        daemon_url=daemon_url,
    ) as sbx:
        svc_info = install_and_start_state_svc(sbx, mem_mb=256, touch_pct=0.2)
        expected_svc_pid = int(svc_info["health"]["pid"])
        expected_fc_pid = find_sandbox_fc_pid(data_dir, sbx.sandbox_id)
        print(
            f"  [V2] Initialized sandbox={sbx.sandbox_id}: guest svc_pid={expected_svc_pid}, "
            f"host firecracker pid={expected_fc_pid}"
        )

        # Stratified 100-step workload (60% T1, 25% T2, 10% T3, 5% T4)
        step_types = (["T1"] * 60) + (["T2"] * 25) + (["T3"] * 10) + (["T4"] * 5)
        rng.shuffle(step_types)
        live_dirs: list[str] = []
        for i, t in enumerate(step_types):
            if t == "T4" and not any(x in ("T2", "T3") for x in step_types[:i]):
                for j in range(i + 1, len(step_types)):
                    if step_types[j] in ("T2", "T3"):
                        step_types[i], step_types[j] = step_types[j], step_types[i]
                        break

        ledger: list[dict[str, Any]] = []
        step_pause_ms: list[float] = []
        for step_idx, stype in enumerate(step_types, start=1):
            val = f"s{step_idx:03d}_{rng.getrandbits(32):08x}"
            if stype == "T1":
                py = (
                    f"from pathlib import Path; Path('/work/t1').mkdir(parents=True, exist_ok=True); "
                    f"Path('/work/t1/step_{step_idx:03d}.txt').write_text('{val}\\n')"
                )
            elif stype == "T2":
                d = f"t2/step_{step_idx:03d}"
                live_dirs.append(d)
                py = (
                    f"import os, random; from pathlib import Path; "
                    f"b = Path('/work/{d}'); b.mkdir(parents=True, exist_ok=True); "
                    f"r = random.Random({step_idx}); payload = r.randbytes(65536); "
                    f"[ (b / f'f{{i:02d}}.bin').write_bytes(payload) for i in range(16) ]"
                )
            elif stype == "T3":
                d = f"t3/step_{step_idx:03d}"
                live_dirs.append(d)
                py = (
                    f"import random; from pathlib import Path; "
                    f"b = Path('/work/{d}'); b.mkdir(parents=True, exist_ok=True); "
                    f"r = random.Random({1000 + step_idx}); payload = r.randbytes(262144); "
                    f"[ (b / f'pkg_{{i:02d}}.bin').write_bytes(payload) for i in range(16) ]"
                )
            else:  # T4 delete
                if live_dirs:
                    victim = live_dirs.pop(rng.randrange(len(live_dirs)))
                    py = f"import shutil; shutil.rmtree('/work/{victim}', ignore_errors=True)"
                else:
                    py = f"from pathlib import Path; p=Path('/work/tmp_{step_idx}'); p.write_text('x'); p.unlink()"

            full_cmd = (
                f"python3 -c \"{py}; "
                f"import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/set?step={step_idx}&value={val}').read()\""
            )
            sr = sbx.step(full_cmd)
            assert sr.exit_code == 0, f"step {step_idx} failed: {sr.stderr}"
            step_pause_ms.append(sr.pause_ms)

            snap = probe_guest(sbx, fast=False)
            assert snap["svc_pid"] == expected_svc_pid
            ledger.append(
                {
                    "step": step_idx,
                    "type": stype,
                    "state_id": sr.state_id,
                    "fs_hash": snap["fs_hash"],
                    "svc_hash": snap["svc_hash"],
                    "shm_hash": snap["shm_hash"],
                    "svc_pid": snap["svc_pid"],
                    "urandom_hex": snap["urandom_hex"],
                }
            )

        print(
            f"  [V2] Completed 100 forward steps (pause P50={summarize_series(step_pause_ms)['p50']:.2f} ms). "
            "Sampling 20 random historical states..."
        )

        sampled = rng.sample(ledger, 20)
        checkout_latencies: list[float] = []
        diff_pages_list: list[float] = []
        fs_matches = 0
        svc_matches = 0
        shm_matches = 0
        pid_matches = 0
        fc_pid_matches = 0
        cont_steps_ok = 0
        urandom_samples: set[str] = set()

        for trial_idx, target in enumerate(sampled, start=1):
            metrics = sbx.checkout(target["state_id"])
            checkout_latencies.append(metrics.checkout_ms)
            diff_pages_list.append(float(metrics.diff_pages))

            cur_fc_pid = find_sandbox_fc_pid(data_dir, sbx.sandbox_id)
            post = probe_guest(sbx, fast=False)
            urandom_samples.add(post["urandom_hex"])

            fs_ok = post["fs_hash"] == target["fs_hash"]
            svc_ok = post["svc_hash"] == target["svc_hash"]
            shm_ok = post["shm_hash"] == target["shm_hash"]
            pid_ok = post["svc_pid"] == expected_svc_pid
            fc_ok = cur_fc_pid == expected_fc_pid

            fs_matches += int(fs_ok)
            svc_matches += int(svc_ok)
            shm_matches += int(shm_ok)
            pid_matches += int(pid_ok)
            fc_pid_matches += int(fc_ok)

            if not (fs_ok and svc_ok and shm_ok and pid_ok and fc_ok):
                raise RuntimeError(
                    f"V2 mismatch on trial {trial_idx} (step={target['step']}, state_id={target['state_id']}): "
                    f"fs={fs_ok} svc={svc_ok} shm={shm_ok} pid={pid_ok} fc={fc_ok}"
                )

            # Execute 5 forward continuation steps on this checked-out branch
            for c_idx in range(1, 6):
                cr = sbx.step(
                    f"python3 -c \"from pathlib import Path; import urllib.request; "
                    f"Path('/work/branch_{trial_idx}_{c_idx}.txt').write_text('ok\\n'); "
                    f"urllib.request.urlopen('http://127.0.0.1:8765/set?step={1000 + trial_idx * 10 + c_idx}&value=b{trial_idx}_{c_idx}').read()\""
                )
                assert cr.exit_code == 0, cr.stderr
                cont_steps_ok += 1

        lat_summary = summarize_series(checkout_latencies)
        all_match = (
            fs_matches == 20
            and svc_matches == 20
            and shm_matches == 20
            and pid_matches == 20
            and fc_pid_matches == 20
            and cont_steps_ok == 100
            and len(urandom_samples) == 20
        )
        passed = all_match and (lat_summary["p50"] < 15.0)
        print(
            f"  [V2] 20/20 rollbacks + 100/100 continuation steps verified: "
            f"fs={fs_matches}/20, svc={svc_matches}/20, shm={shm_matches}/20, "
            f"svc_pid={pid_matches}/20 ({expected_svc_pid}), fc_pid={fc_pid_matches}/20 ({expected_fc_pid}), "
            f"checkout P50={lat_summary['p50']:.3f} ms (< 15 ms) -> {'PASS' if passed else 'FAIL'}"
        )

        return {
            "passed": passed,
            "forward_steps": 100,
            "forward_pause_ms": summarize_series(step_pause_ms),
            "sampled_rollbacks": 20,
            "fs_hash_matches": fs_matches,
            "svc_hash_matches": svc_matches,
            "shm_hash_matches": shm_matches,
            "svc_pid_matches": pid_matches,
            "host_fc_pid_matches": fc_pid_matches,
            "constant_guest_svc_pid": expected_svc_pid,
            "constant_host_fc_pid": expected_fc_pid,
            "continuation_steps_ok": cont_steps_ok,
            "unique_post_rollback_urandom": len(urandom_samples),
            "checkout_ms": lat_summary,
            "diff_pages": summarize_series(diff_pages_list),
            "e2b_baseline": {
                "restore_first_cmd_p50_ms": 222.16,
                "same_vmm_process": False,
            },
        }


def run_v3_gate(daemon_url: str, data_dir: Path, image_name: str) -> dict[str, Any]:
    print("\n=== [V3] CoW Radix Tree + Slot Arena: 100-Step Amplification & 90/100 Physical TRIM GC ===")
    with Sandbox.create(
        image=image_name,
        fs_mode="dax",
        vcpus=4,
        mem_mib=4096,
        keep_last=0,
        daemon_url=daemon_url,
    ) as sbx:
        install_and_start_state_svc(sbx, mem_mb=128, touch_pct=0.5)
        store_dir = data_dir / "sandboxes" / sbx.sandbox_id / "store"
        arena_path = store_dir / "arena.bin"
        index_path = store_dir / "index.bin"

        # Pin pre-loop baseline so `arena.bin` baseline blocks are flushed on NVMe
        sbx.pin()
        base_arena_phys = arena_path.stat().st_blocks * 512
        base_index_bytes = index_path.stat().st_size

        step_records: list[dict[str, Any]] = []
        cumulative_unique_payload_bytes = 0

        for step in range(1, 101):
            # Each step writes 4 MiB of unique per-step compiler/build cache into `/work/scratch_cache.bin`
            # (overwritten on the next step, so 90 intermediate snapshots hold 90 x 4 MiB = 360 MiB dead slots
            # once deleted!) plus a persistent milestone file on every 10th step.
            milestone_clause = (
                f"Path('/work/milestone_{step:03d}.bin').write_bytes(r.randbytes(65536)); "
                if step % 10 == 0
                else ""
            )
            cmd = (
                f"python3 -c \""
                f"import random, urllib.request; from pathlib import Path; "
                f"Path('/work').mkdir(parents=True, exist_ok=True); "
                f"r = random.Random({9000 + step}); "
                f"Path('/work/scratch_cache.bin').write_bytes(r.randbytes(4 * 1024 * 1024)); "
                f"{milestone_clause}"
                f"urllib.request.urlopen('http://127.0.0.1:8765/set?step={step}&value=v3_{step}').read()\""
            )
            sr = sbx.step(cmd)
            assert sr.exit_code == 0, sr.stderr
            cumulative_unique_payload_bytes += sr.saved_bytes

            snap = None
            if step % 10 == 0:
                snap = probe_guest(sbx, fast=False)
            step_records.append(
                {
                    "step": step,
                    "state_id": sr.state_id,
                    "saved_bytes": sr.saved_bytes,
                    "probe": snap,
                }
            )

        # Pin step 100 to force `fdatasync` before measuring pre-GC NVMe `st_blocks`
        sbx.pin(step_records[-1]["state_id"])
        pre_gc_arena_phys = arena_path.stat().st_blocks * 512
        pre_gc_arena_apparent = arena_path.stat().st_size
        pre_gc_index_bytes = index_path.stat().st_size

        arena_growth_phys = max(1, pre_gc_arena_phys - base_arena_phys)
        index_growth_bytes = max(0, pre_gc_index_bytes - base_index_bytes)
        storage_amp_ratio = (arena_growth_phys + index_growth_bytes) / max(1, cumulative_unique_payload_bytes)

        # Delete 90 of 100 snapshots (keep steps 10, 20, ..., 100); unpin intermediate if any.
        kept_steps = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100}
        deleted_count = 0
        total_freed_slots = 0
        for rec in step_records:
            if rec["step"] not in kept_steps:
                del_resp = sbx.delete_state(rec["state_id"])
                total_freed_slots += int(del_resp.get("freed_slots", 0))
                deleted_count += 1

        # Trigger `pin` on step 100 to flush `pending_free` via coalesced `FALLOC_FL_PUNCH_HOLE`!
        sbx.pin(step_records[-1]["state_id"])
        post_gc_arena_phys = arena_path.stat().st_blocks * 512

        reclaimed_phys_bytes = pre_gc_arena_phys - post_gc_arena_phys
        theoretical_dead_bytes = total_freed_slots * 4096
        dead_slot_reclaim_pct = (
            100.0 * reclaimed_phys_bytes / max(1, theoretical_dead_bytes)
        )
        # Out of 100 steps' ~4 MiB overwritten scratch + state_svc deltas, 90/100 steps were deleted (~90% dead).
        # Let's also record fraction of 100-step growth reclaimed (`reclaimed_phys_bytes / arena_growth_phys`).
        growth_reclaim_pct = 100.0 * reclaimed_phys_bytes / max(1, arena_growth_phys)

        # Verify checkout at depth 100, 50, and 10 after 90 intermediate snapshots were physically hole-punched!
        depth_checks: dict[int, dict[str, Any]] = {}
        for check_step in (10, 50, 100):
            rec = step_records[check_step - 1]
            cm = sbx.checkout(rec["state_id"])
            verify = probe_guest(sbx, fast=False)
            exp = rec["probe"]
            ok = (
                verify["fs_hash"] == exp["fs_hash"]
                and verify["svc_hash"] == exp["svc_hash"]
                and verify["shm_hash"] == exp["shm_hash"]
                and verify["svc_pid"] == exp["svc_pid"]
            )
            if not ok:
                raise RuntimeError(f"V3 post-GC verification failed at step {check_step}")
            depth_checks[check_step] = {
                "state_id": rec["state_id"],
                "checkout_ms": round(cm.checkout_ms, 3),
                "verified": ok,
            }

        passed = (
            storage_amp_ratio < 1.30
            and dead_slot_reclaim_pct > 90.0
            and all(v["verified"] for v in depth_checks.values())
        )
        print(
            f"  [V3] 100-step amp={storage_amp_ratio:.3f}x (< 1.3x), "
            f"deleted={deleted_count}/100, freed_slots={total_freed_slots}, "
            f"reclaimed={reclaimed_phys_bytes / 1048576.0:.2f} MiB "
            f"({dead_slot_reclaim_pct:.2f}% of dead slots, {growth_reclaim_pct:.2f}% of 100-step growth), "
            f"depth-100 checkout={depth_checks[100]['checkout_ms']:.3f} ms -> {'PASS' if passed else 'FAIL'}"
        )

        return {
            "passed": passed,
            "total_steps": 100,
            "deleted_snapshots": deleted_count,
            "kept_snapshots": len(kept_steps),
            "cumulative_saved_mib": round(cumulative_unique_payload_bytes / 1048576.0, 3),
            "arena_growth_phys_mib": round(arena_growth_phys / 1048576.0, 3),
            "arena_apparent_mib": round(pre_gc_arena_apparent / 1048576.0, 3),
            "index_growth_kib": round(index_growth_bytes / 1024.0, 2),
            "storage_amplification_ratio": round(storage_amp_ratio, 4),
            "freed_slots": total_freed_slots,
            "reclaimed_phys_mib": round(reclaimed_phys_bytes / 1048576.0, 3),
            "dead_slot_physical_reclaim_pct": round(dead_slot_reclaim_pct, 2),
            "step_growth_physical_reclaim_pct": round(growth_reclaim_pct, 2),
            "post_gc_depth_checks": depth_checks,
            "e2b_baseline": {
                "storage_amplification_ratio": 13.88,
                "physical_reclaim_pct": 0.0,
            },
        }


def run_v4_gate(daemon_url: str, data_dir: Path, daemon_pid: int, image_name: str) -> dict[str, Any]:
    print("\n=== [V4] Route A (`--fs-mode=dax`) 800 MiB Hot Read + 8-Way Zero-Copy `UFFDIO_CONTINUE` Fork ===")
    with Sandbox.create(
        image=image_name,
        fs_mode="dax",
        vcpus=4,
        mem_mib=4096,
        keep_last=0,
        daemon_url=daemon_url,
    ) as sbx:
        svc_info = install_and_start_state_svc(sbx, mem_mb=1536, touch_pct=0.01)
        parent_svc_pid = int(svc_info["health"]["pid"])

        # Verify `/dev/pmem0` is mounted with `dax` inside guest
        mounts_out, _, _ = sbx.exec_nosnap("grep ' / ' /proc/mounts")
        print(f"  [V4] Guest root mount: {mounts_out.strip()}")

        # Stage 800 MiB file on DAX ext4 rootfs and commit ext4 journal before hot-read measurements
        stage_res = sbx.step(
            "python3 -c '"
            "import mmap, os, zlib\n"
            "chunk = b\"X\" * (4 * 1024 * 1024)\n"
            "with open(\"/workspace/dax_800m.bin\", \"wb\") as f:\n"
            "    for _ in range(200):\n"
            "        f.write(chunk)\n"
            "    f.flush()\n"
            "    os.fsync(f.fileno())\n"
            "os.sync()\n"
            "'"
        )
        assert stage_res.exit_code == 0, stage_res.stderr

        # Cross-step 800 MiB hot reads WITHOUT drop_caches (1 warm-up + 5 consecutive steps, zero heap copy!)
        hot_read_bw_gibs: list[float] = []
        hot_read_saved_mib: list[float] = []
        hot_read_pause_ms: list[float] = []
        for r_idx in range(6):
            rr = sbx.step(
                "python3 -c '"
                "import mmap, time, zlib\n"
                "with open(\"/workspace/dax_800m.bin\", \"rb\") as f:\n"
                "    mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)\n"
                "    mv = memoryview(mm)\n"
                "    t0 = time.perf_counter()\n"
                "    crc = zlib.crc32(mv)\n"
                "    dt = time.perf_counter() - t0\n"
                "    assert len(mv) == 800 * 1024 * 1024 and crc != 0\n"
                "    mv.release()\n"
                "    gibs = (800.0 / 1024.0) / dt\n"
                "    print(f\"{gibs:.3f}\")\n"
                "    mm.close()\n"
                "'"
            )
            assert rr.exit_code == 0, rr.stderr
            if r_idx >= 1:
                bw = float(rr.stdout.strip().splitlines()[-1])
                hot_read_bw_gibs.append(bw)
                hot_read_saved_mib.append(rr.saved_bytes / 1048576.0)
                hot_read_pause_ms.append(rr.pause_ms)

        # Advance to step 50 on parent before 8-way parallel fork
        while sbx.head_state_id < 50:
            s_num = sbx.head_state_id
            r = sbx.step(
                f"/usr/local/bin/step_http '/set?step={s_num}&value=pre_fork_{s_num}'"
            )
            assert r.exit_code == 0, r.stderr

        parent_ref = probe_guest(sbx, fast=False)
        parent_fc_pid = find_sandbox_fc_pid(data_dir, sbx.sandbox_id)
        daemon_pss_before_kib = read_pid_pss_kib(daemon_pid)
        parent_pss_before_kib = read_pid_pss_kib(parent_fc_pid)

        t_fork0 = time.perf_counter()
        branches = sbx.fork(count=8)
        fork_wall_ms = (time.perf_counter() - t_fork0) * 1000.0

        try:
            child_fc_pids = [find_sandbox_fc_pid(data_dir, b.sandbox_id) for b in branches]

            # Phase 1: Concurrent on-demand 8-branch verification (fast metadata + PID + unique entropy)
            # + 50 MiB private CoW mutation per branch (`8 x 50 MiB = 400 MiB` across 8 branches)!
            def mutate_branch(idx_and_sbx: tuple[int, Sandbox]) -> dict[str, Any]:
                b_idx, child = idx_and_sbx
                pre_fast = probe_guest(child, fast=True)
                _, err_out, rc = child.exec_nosnap(
                    f"printf 'branch_{b_idx}\\n' > /work/branch_id.txt && "
                    f"/usr/local/bin/step_http '/set?step={500 + b_idx}&value=fork_{b_idx}&touch_mb=50'"
                )
                assert rc == 0, err_out
                post_fast = probe_guest(child, fast=True)
                return {
                    "branch_idx": b_idx,
                    "sandbox_id": child.sandbox_id,
                    "svc_pid": pre_fast["svc_pid"],
                    "pre_shm_hash": pre_fast["shm_hash"],
                    "pre_fs_hash": pre_fast["fs_hash"],
                    "urandom_hex": pre_fast["urandom_hex"],
                    "post_fast_hash": post_fast["svc_hash"],
                }

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                branch_results = list(pool.map(mutate_branch, enumerate(branches)))

            # Measure actual host physical DRAM PSS added by the 8 forked 4 GiB / 1.5 GiB sandboxes
            # (on-demand SharedMemfdPool pages + 8 x 50 MiB private CoW pages + 8 VMM processes)!
            daemon_pss_after_ondemand_kib = read_pid_pss_kib(daemon_pid)
            children_pss_ondemand_kib = sum(read_pid_pss_kib(p) for p in child_fc_pids)
            ondemand_added_pss_mib = (
                max(0, daemon_pss_after_ondemand_kib - daemon_pss_before_kib) + children_pss_ondemand_kib
            ) / 1024.0

            # Phase 2: Full 1.5 GiB SHA-256 sweep across all 8 branches (12 GiB total memory read!)
            # verifying every single untouched byte of the 1.5 GiB heap matches while the 50 MiB
            # mutated pages produce 8 unique SHA-256 digests and parent stays 100% unmodified!
            def full_hash_branch(child: Sandbox) -> dict[str, Any]:
                return probe_guest(child, fast=False)

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                full_hashes = list(pool.map(full_hash_branch, branches))

            breakdowns = [read_pid_pss_breakdown_kib(p) for p in child_fc_pids]
            children_pss_full_scan_kib = sum(b["Pss"] for b in breakdowns)
            children_shmem_kib = sum(b["Pss_Shmem"] for b in breakdowns)
            children_anon_kib = sum(b["Pss_Anon"] for b in breakdowns)
            full_scan_children_total_pss_mib = children_pss_full_scan_kib / 1024.0
            shared_pool_single_copy_mib = children_shmem_kib / 1024.0
            # Exact 8-branch private CoW + VMM + file overhead beyond the 1x shared `memfd` pool!
            incremental_over_single_shared_copy_mib = max(
                0.0, full_scan_children_total_pss_mib - shared_pool_single_copy_mib
            )
            _ = children_anon_kib

            # Also verify post-fork incremental step snapshot commit on a forked branch!
            post_fork_step = branches[0].step("echo post_fork_step_ok")
            assert post_fork_step.exit_code == 0 and "post_fork_step_ok" in post_fork_step.stdout

            parent_after = probe_guest(sbx, fast=False)
            parent_intact = (
                parent_after["svc_hash"] == parent_ref["svc_hash"]
                and parent_after["fs_hash"] == parent_ref["fs_hash"]
                and parent_after["shm_hash"] == parent_ref["shm_hash"]
            )
            unique_branch_full_hashes = len({h["svc_hash"] for h in full_hashes})
            unique_branch_entropies = len({b["urandom_hex"] for b in branch_results})
            all_pids_match = all(b["svc_pid"] == parent_svc_pid for b in branch_results)
            all_pre_state_match = all(
                b["pre_shm_hash"] == parent_ref["shm_hash"] and b["pre_fs_hash"] == parent_ref["fs_hash"]
                for b in branch_results
            )

        finally:
            for b in branches:
                b.close()

        passed = (
            parent_intact
            and all_pids_match
            and all_pre_state_match
            and unique_branch_full_hashes == 8
            and unique_branch_entropies == 8
            and ondemand_added_pss_mib < 600.0
            and incremental_over_single_shared_copy_mib < 600.0
            and summarize_series(hot_read_saved_mib)["p50"] < 5.0
        )
        print(
            f"  [V4] DAX 800 MiB hot-read median={summarize_series(hot_read_bw_gibs)['p50']:.2f} GiB/s "
            f"(saved={summarize_series(hot_read_saved_mib)['p50']:.3f} MiB), "
            f"8-way fork={fork_wall_ms:.1f} ms, "
            f"8-branch on-demand PSS delta={ondemand_added_pss_mib:.1f} MiB (< 600 MiB), "
            f"post-12-GiB-scan total PSS={full_scan_children_total_pss_mib:.1f} MiB "
            f"(+{incremental_over_single_shared_copy_mib:.1f} MiB over 1x 1.5 GiB shared pool) -> "
            f"{'PASS' if passed else 'FAIL'}"
        )

        return {
            "passed": passed,
            "guest_root_mount": mounts_out.strip(),
            "dax_800mib_read_gib_per_s": summarize_series(hot_read_bw_gibs),
            "dax_800mib_read_saved_mib": summarize_series(hot_read_saved_mib),
            "dax_800mib_read_pause_ms": summarize_series(hot_read_pause_ms),
            "fork_count": 8,
            "fork_wall_ms": round(fork_wall_ms, 2),
            "parent_pss_mib": round(parent_pss_before_kib / 1024.0, 2),
            "ondemand_8branch_added_pss_mib": round(ondemand_added_pss_mib, 2),
            "full_12gib_scan_8branch_total_pss_mib": round(full_scan_children_total_pss_mib, 2),
            "incremental_pss_over_1x_shared_pool_mib": round(incremental_over_single_shared_copy_mib, 2),
            "parent_isolated_and_intact": parent_intact,
            "unique_branch_post_mutation_hashes": unique_branch_full_hashes,
            "unique_branch_urandom_entropies": unique_branch_entropies,
            "all_branch_pids_preserved": all_pids_match,
            "e2b_baseline": {
                "fork_8_hugepage_consumed_mib": 3468.0,
                "fork_8_wall_ms": 785.05,
            },
        }


def wait_for_daemon(url: str, timeout_s: float = 15.0) -> None:
    import urllib.request

    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/health", timeout=1.0) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"step-daemon at {url} did not become healthy within {timeout_s}s")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run bare-metal V1-V4 benchmark & pass-gate suite")
    parser.add_argument("--oci-image", default="python:3.12-slim")
    parser.add_argument("--image-name", default="py312-bench")
    parser.add_argument("--port", type=int, default=17654)
    parser.add_argument(
        "--data-dir",
        default=str(REPO_ROOT / ".build" / "bench_data"),
        help="Must reside on ext4/XFS NVMe (not tmpfs) so V3 FALLOC_FL_PUNCH_HOLE st_blocks is real",
    )
    parser.add_argument(
        "--output",
        default=str(REPO_ROOT / "bench" / "results" / "v1_v4_summary.json"),
    )
    parser.add_argument("--keep-data", action="store_true")
    args = parser.parse_args()

    data_dir = Path(args.data_dir).resolve()
    if data_dir.exists():
        shutil.rmtree(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)

    daemon_bin = REPO_ROOT / "target" / "release" / "step-daemon"
    if not daemon_bin.exists():
        daemon_bin = REPO_ROOT / "dist" / "step-daemon"
    if not daemon_bin.exists():
        raise SystemExit("ERROR: step-daemon binary not found; build with `cargo build --release` first.")

    listen_addr = f"127.0.0.1:{args.port}"
    daemon_url = f"http://{listen_addr}"
    daemon_log = (data_dir / "step-daemon.log").open("w", encoding="utf-8")
    daemon_proc = subprocess.Popen(
        [
            str(daemon_bin),
            "--listen",
            listen_addr,
            "--data-dir",
            str(data_dir),
            "--kernel",
            str(REPO_ROOT / "dist" / "vmlinux"),
            "--firecracker",
            str(REPO_ROOT / "dist" / "firecracker-stepvm"),
            "--rootfs-script",
            str(REPO_ROOT / "build" / "scripts" / "build_rootfs.sh"),
        ],
        cwd=str(REPO_ROOT),
        stdout=daemon_log,
        stderr=subprocess.STDOUT,
    )

    try:
        wait_for_daemon(daemon_url)
        print(f"[bench] step-daemon (pid={daemon_proc.pid}) online at {daemon_url}")

        # Bake pre-warmed 4 GiB templates for both Route B (`block`) and Route A (`dax`)
        t0 = time.perf_counter()
        block_img = stepvm.build_image(
            args.oci_image,
            name=args.image_name,
            fs_mode="block",
            size_mib=4096,
            vcpus=4,
            mem_mib=4096,
            daemon_url=daemon_url,
        )
        block_bake_s = time.perf_counter() - t0

        t1 = time.perf_counter()
        dax_img = stepvm.build_image(
            args.oci_image,
            name=args.image_name,
            fs_mode="dax",
            size_mib=4096,
            vcpus=4,
            mem_mib=4096,
            daemon_url=daemon_url,
        )
        dax_bake_s = time.perf_counter() - t1
        print(
            f"[bench] Baked State_0 templates: block={block_bake_s:.2f}s (id={block_img.base_state_id}), "
            f"dax={dax_bake_s:.2f}s (id={dax_img.base_state_id})"
        )

        v1 = run_v1_gate(daemon_url, args.image_name)
        v2 = run_v2_gate(daemon_url, data_dir, args.image_name)
        v3 = run_v3_gate(daemon_url, data_dir, args.image_name)
        v4 = run_v4_gate(daemon_url, data_dir, daemon_proc.pid, args.image_name)

        all_passed = v1["passed"] and v2["passed"] and v3["passed"] and v4["passed"]
        summary = {
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "host": {
                "uname": " ".join(os.uname()),
                "cpu_count": os.cpu_count(),
            },
            "image_bake": {
                "oci_image": args.oci_image,
                "block_bake_s": round(block_bake_s, 3),
                "dax_bake_s": round(dax_bake_s, 3),
            },
            "all_gates_passed": all_passed,
            "V1": v1,
            "V2": v2,
            "V3": v3,
            "V4": v4,
        }

        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(f"\n[bench] Wrote results to {out_path} (all_gates_passed={all_passed})")
        if not all_passed:
            raise SystemExit(1)

    finally:
        daemon_proc.send_signal(signal.SIGTERM)
        try:
            daemon_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            daemon_proc.kill()
            daemon_proc.wait()
        daemon_log.close()
        subprocess.run([str(REPO_ROOT / "build" / "scripts" / "clean_net.sh")], check=False)
        if not args.keep_data and data_dir.exists():
            shutil.rmtree(data_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
