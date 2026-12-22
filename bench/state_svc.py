#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stateful in-sandbox HTTP daemon for verifying memory and tmpfs snapshot fidelity.

Stdlib-only so it runs inside any Python 3 OCI rootfs without extra packages.
Workload and SHA-256 hash semantics match `step-snapshot-bench/bench/state_svc.py` 1:1.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Dict, Tuple
from urllib.parse import parse_qs, urlparse

PAGE_SIZE = 4096
WORK_ROOT = Path("/work")


def sha256_file(p: Path) -> Tuple[str, int]:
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


def walk_fs_hash() -> Tuple[str, int, int]:
    if not WORK_ROOT.exists():
        return hashlib.sha256(b"").hexdigest(), 0, 0
    entries: Dict[str, Tuple[str, int]] = {}
    for root, dirs, files in os.walk(WORK_ROOT):
        dirs.sort()
        files.sort()
        rp = Path(root)
        for name in files:
            p = rp / name
            rel = str(p.relative_to(WORK_ROOT))
            if p.is_symlink():
                t = os.readlink(p)
                entries[rel] = (hashlib.sha256(f"SYMLINK:{t}".encode("utf-8")).hexdigest(), len(t))
            else:
                entries[rel] = sha256_file(p)
    h = hashlib.sha256()
    total = 0
    for rel in sorted(entries):
        d, sz = entries[rel]
        h.update(f"{rel}:{d}\n".encode("utf-8"))
        total += sz
    return h.hexdigest(), len(entries), total


def get_rss_mb() -> float:
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    kb = int(line.split()[1])
                    return round(kb / 1024.0, 2)
    except Exception:
        pass
    return -1.0


class MemoryState:
    def __init__(self, mem_mb: int, touch_pct: float, seed: int, shm_path: str) -> None:
        self.mem_mb = mem_mb
        self.touch_pct = touch_pct
        self.seed = seed
        self.shm_path = Path(shm_path)
        self.lock = threading.Lock()
        self.data: Dict[str, str] = {}
        self.counter: int = 0

        total_bytes = mem_mb * 1024 * 1024
        self.n_pages = total_bytes // PAGE_SIZE
        rng = random.Random(seed)
        chunk_mb = 4
        chunk = bytearray(rng.randbytes(chunk_mb * 1024 * 1024))
        full_chunks = mem_mb // chunk_mb
        rem_bytes = total_bytes - full_chunks * len(chunk)
        self.buf = bytearray(chunk) * full_chunks
        if rem_bytes > 0:
            self.buf.extend(chunk[:rem_bytes])

        mv = memoryview(self.buf)
        for p in range(self.n_pages):
            off = p * PAGE_SIZE
            struct.pack_into("<Q", mv, off, (p ^ (seed << 16)) & 0xFFFFFFFFFFFFFFFF)

        self.shm_path.parent.mkdir(parents=True, exist_ok=True)
        self.shm_path.write_text("", encoding="utf-8")

    def set_step(self, step: int, value: str, touch_mb: int = 0) -> Dict[str, object]:
        with self.lock:
            self.data[str(step)] = value
            self.counter += 1
            if touch_mb > 0:
                k = min(self.n_pages, (touch_mb * 1024 * 1024) // PAGE_SIZE)
            else:
                k = max(1, int(self.n_pages * self.touch_pct / 100.0))
            step_rng = random.Random(f"{self.seed}:{step}:{self.counter}:{value}")
            digest = hashlib.sha256(f"{step}:{self.counter}:{value}".encode("utf-8")).digest()
            stamp = struct.pack("<II", step & 0xFFFFFFFF, self.counter & 0xFFFFFFFF) + digest
            stamp_len = len(stamp)
            mv = memoryview(self.buf)
            if k <= 1024:
                pages = step_rng.sample(range(self.n_pages), k)
                for p in pages:
                    off = p * PAGE_SIZE
                    mv[off : off + stamp_len] = stamp
            else:
                # O(1)-auxiliary-memory bijective coprime permutation over `[0 .. self.n_pages)`:
                # touches `k` strictly unique 4 KiB pages uniformly across `self.buf` without
                # allocating multi-MiB Python `set`/`list` containers during CoW PSS benchmarks.
                start = step_rng.randrange(self.n_pages)
                stride = step_rng.randrange(1, max(2, self.n_pages))
                while math.gcd(stride, self.n_pages) != 1:
                    stride = (stride + 1) % self.n_pages
                    if stride == 0:
                        stride = 1
                p = start
                n_pages = self.n_pages
                for _ in range(k):
                    off = p * PAGE_SIZE
                    mv[off : off + stamp_len] = stamp
                    p = (p + stride) % n_pages

            with self.shm_path.open("a", encoding="utf-8") as f:
                f.write(f"step={step} value={value}\n")
                f.flush()

            return {
                "ok": True,
                "pid": os.getpid(),
                "counter": self.counter,
                "touched_pages": k,
                "rss_mb": get_rss_mb(),
            }

    def compute_hash(self, fast_meta_only: bool = False) -> Dict[str, object]:
        with self.lock:
            state_json = json.dumps(self.data, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if fast_meta_only:
                mem_hash = "skipped"
                combined = hashlib.sha256(
                    state_json + b"|" + str(self.counter).encode("utf-8")
                ).hexdigest()
            else:
                mem_hash = hashlib.sha256(self.buf).hexdigest()
                combined = hashlib.sha256(
                    state_json + b"|" + str(self.counter).encode("utf-8") + b"|" + mem_hash.encode("utf-8")
                ).hexdigest()
            if self.shm_path.exists():
                shm_hash = hashlib.sha256(self.shm_path.read_bytes()).hexdigest()
            else:
                shm_hash = ""
            return {
                "pid": os.getpid(),
                "counter": self.counter,
                "keys": len(self.data),
                "mem_mb": self.mem_mb,
                "rss_mb": get_rss_mb(),
                "mem_hash": mem_hash,
                "svc_hash": combined,
                "shm_hash": shm_hash,
            }


def make_handler(state: MemoryState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: Dict[str, object]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/health":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "pid": os.getpid(),
                        "mem_mb": state.mem_mb,
                        "rss_mb": get_rss_mb(),
                        "counter": state.counter,
                    },
                )
            elif parsed.path == "/hash":
                fast = qs.get("fast", ["0"])[0] == "1"
                self._send_json(200, state.compute_hash(fast_meta_only=fast))
            elif parsed.path == "/probe":
                fast = qs.get("fast", ["0"])[0] == "1"
                svc = state.compute_hash(fast_meta_only=fast)
                fs_hash, file_count, total_bytes = walk_fs_hash()
                self._send_json(
                    200,
                    {
                        "fs_hash": fs_hash,
                        "file_count": file_count,
                        "total_work_bytes": total_bytes,
                        "svc_hash": svc["svc_hash"],
                        "svc_mem_hash": svc["mem_hash"],
                        "shm_hash": svc["shm_hash"],
                        "svc_pid": int(svc["pid"]),
                        "svc_counter": int(svc["counter"]),
                        "svc_rss_mb": float(svc["rss_mb"]),
                        "urandom_hex": os.urandom(16).hex(),
                        "wall_time": time.time(),
                    },
                )
            elif parsed.path == "/set":
                step = int(qs["step"][0])
                value = qs["value"][0]
                touch_mb = int(qs.get("touch_mb", ["0"])[0])
                self._send_json(200, state.set_step(step, value, touch_mb=touch_mb))
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/set":
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                step = int(body["step"])
                value = str(body["value"])
                touch_mb = int(body.get("touch_mb", 0))
                self._send_json(200, state.set_step(step, value, touch_mb=touch_mb))
            else:
                self._send_json(404, {"error": "not found"})

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="Stateful memory service for stepvm V1-V4 bench")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--mem-mb", type=int, default=1536)
    parser.add_argument("--touch-pct", type=float, default=0.05)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--shm-path", default="/dev/shm/state")
    args = parser.parse_args()

    state = MemoryState(
        mem_mb=args.mem_mb,
        touch_pct=args.touch_pct,
        seed=args.seed,
        shm_path=args.shm_path,
    )
    server = HTTPServer((args.host, args.port), make_handler(state))
    server.serve_forever()


if __name__ == "__main__":
    main()
