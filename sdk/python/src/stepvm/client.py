"""HTTP/JSON synchronous and asynchronous SDK bindings for `step-daemon`."""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

DEFAULT_DAEMON_URL = os.environ.get("STEPVM_DAEMON_URL", "http://127.0.0.1:7654")


class StepVmError(RuntimeError):
    """Raised when `step-daemon` returns a non-2xx HTTP status or error payload."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(f"stepvm API error ({status_code}): {message}")
        self.status_code = status_code
        self.message = message


@dataclass(frozen=True)
class StepResult:
    """Atomic result of executing one Agent step and capturing its quiescent snapshot."""

    stdout: str
    stderr: str
    exit_code: int
    state_id: int
    exec_ms: float
    pause_ms: float
    saved_bytes: int
    new_slots: int
    unbound_pages: int


@dataclass(frozen=True)
class CheckoutMetrics:
    """Metrics returned by an in-place differential reset (`checkout`)."""

    state_id: int
    diff_pages: int
    restored_bytes: int
    zeroed_pages: int
    checkout_ms: float


@dataclass(frozen=True)
class StateInfo:
    """Metadata of a committed `StateID` node in the sandbox DAG."""

    state_id: int
    parent_id: int | None
    pinned: bool
    active_forks: int
    saved_bytes: int


@dataclass(frozen=True)
class ImageInfo:
    """Pre-warmed MicroVM template image metadata."""

    name: str
    fs_mode: str
    base_state_id: int
    rootfs_path: str


def _http_json(
    base_url: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 120.0,
) -> dict[str, Any]:
    url = f"{base_url.rstrip('/')}{path}"
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return json.loads(raw.decode("utf-8")) if raw else {}
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        try:
            msg = json.loads(err_body).get("error", err_body)
        except Exception:
            msg = err_body
        raise StepVmError(exc.code, msg) from exc


def build_image(
    oci_ref: str,
    name: str,
    fs_mode: str = "dax",
    size_mib: int = 2048,
    vcpus: int = 2,
    mem_mib: int = 512,
    daemon_url: str = DEFAULT_DAEMON_URL,
) -> ImageInfo:
    """Convert an OCI/Docker image into an `ext4` rootfs and bake a pre-warmed `State_0`."""
    res = _http_json(
        daemon_url,
        "POST",
        "/v1/images/build",
        {
            "oci_ref": oci_ref,
            "name": name,
            "fs_mode": fs_mode,
            "size_mib": size_mib,
            "vcpus": vcpus,
            "mem_mib": mem_mib,
        },
        timeout=600.0,
    )
    return ImageInfo(
        name=res["name"],
        fs_mode=res["fs_mode"],
        base_state_id=int(res["base_state_id"]),
        rootfs_path=res["rootfs_path"],
    )


class Sandbox:
    """Synchronous handle to a stateful, branchable `stepvm` MicroVM instance."""

    def __init__(
        self,
        sandbox_id: str,
        head_state_id: int,
        fs_mode: str = "dax",
        daemon_url: str = DEFAULT_DAEMON_URL,
    ) -> None:
        self.sandbox_id = sandbox_id
        self.head_state_id = head_state_id
        self.fs_mode = fs_mode
        self.daemon_url = daemon_url

    @classmethod
    def create(
        cls,
        image: str = "default",
        fs_mode: str = "dax",
        vcpus: int = 2,
        mem_mib: int = 512,
        network: bool = False,
        keep_last: int = 20,
        daemon_url: str = DEFAULT_DAEMON_URL,
    ) -> Sandbox:
        res = _http_json(
            daemon_url,
            "POST",
            "/v1/sandboxes",
            {
                "image": image,
                "fs_mode": fs_mode,
                "vcpus": vcpus,
                "mem_mib": mem_mib,
                "network": network,
                "keep_last": keep_last,
            },
        )
        return cls(
            sandbox_id=res["sandbox_id"],
            head_state_id=int(res["head_state_id"]),
            fs_mode=res.get("fs_mode", fs_mode),
            daemon_url=daemon_url,
        )

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def step(
        self,
        cmd: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        sync: bool = False,
        timeout_ms: int = 0,
    ) -> StepResult:
        """Execute `cmd`, quiesce the guest, filter free pages/blocks, and commit a new `StateID`."""
        res = _http_json(
            self.daemon_url,
            "POST",
            f"/v1/sandboxes/{self.sandbox_id}/steps",
            {
                "cmd": cmd,
                "cwd": cwd,
                "env": env or {},
                "sync": sync,
                "timeout_ms": timeout_ms,
            },
        )
        out = StepResult(
            stdout=res["stdout"],
            stderr=res["stderr"],
            exit_code=int(res["exit_code"]),
            state_id=int(res["state_id"]),
            exec_ms=float(res["exec_ms"]),
            pause_ms=float(res["pause_ms"]),
            saved_bytes=int(res["saved_bytes"]),
            new_slots=int(res.get("new_slots", 0)),
            unbound_pages=int(res.get("unbound_pages", 0)),
        )
        self.head_state_id = out.state_id
        return out

    def checkout(self, state_id: int) -> CheckoutMetrics:
        """Perform a same-`vm_fd` in-place differential reset back to `state_id` in 2~10 ms."""
        res = _http_json(
            self.daemon_url,
            "POST",
            f"/v1/sandboxes/{self.sandbox_id}/checkout",
            {"state_id": state_id},
        )
        self.head_state_id = int(res["state_id"])
        return CheckoutMetrics(
            state_id=self.head_state_id,
            diff_pages=int(res["diff_pages"]),
            restored_bytes=int(res["restored_bytes"]),
            zeroed_pages=int(res["zeroed_pages"]),
            checkout_ms=float(res["checkout_ms"]),
        )

    def fork(self, state_id: int | None = None, count: int = 1) -> list[Sandbox]:
        """Spawn `count` zero-copy parallel branches sharing a `SharedMemfdPool` via `UFFDIO_CONTINUE`."""
        target_state = self.head_state_id if state_id is None else state_id
        res = _http_json(
            self.daemon_url,
            "POST",
            f"/v1/sandboxes/{self.sandbox_id}/fork",
            {"state_id": target_state, "count": count},
        )
        return [
            Sandbox(
                sandbox_id=item["sandbox_id"],
                head_state_id=int(item["head_state_id"]),
                fs_mode=item.get("fs_mode", self.fs_mode),
                daemon_url=self.daemon_url,
            )
            for item in res["branches"]
        ]

    def exec_nosnap(
        self,
        cmd: str,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> tuple[str, str, int]:
        """Run a probe command inside the sandbox without taking a snapshot."""
        res = _http_json(
            self.daemon_url,
            "POST",
            f"/v1/sandboxes/{self.sandbox_id}/exec",
            {"cmd": cmd, "cwd": cwd, "env": env or {}},
        )
        return res["stdout"], res["stderr"], int(res["exit_code"])

    def write_file(self, guest_path: str, content: bytes | str) -> None:
        raw = content.encode("utf-8") if isinstance(content, str) else content
        _http_json(
            self.daemon_url,
            "PUT",
            f"/v1/sandboxes/{self.sandbox_id}/files",
            {
                "path": guest_path,
                "content_b64": base64.b64encode(raw).decode("ascii"),
            },
        )

    def read_file(self, guest_path: str) -> bytes:
        q = urllib.parse.urlencode({"path": guest_path})
        res = _http_json(
            self.daemon_url,
            "GET",
            f"/v1/sandboxes/{self.sandbox_id}/files?{q}",
        )
        return base64.b64decode(res["content_b64"])

    def pin(self, state_id: int | None = None) -> None:
        sid = self.head_state_id if state_id is None else state_id
        _http_json(
            self.daemon_url,
            "POST",
            f"/v1/sandboxes/{self.sandbox_id}/states/{sid}/pin",
            {},
        )

    def delete_state(self, state_id: int) -> dict[str, Any]:
        return _http_json(
            self.daemon_url,
            "DELETE",
            f"/v1/sandboxes/{self.sandbox_id}/states/{state_id}",
        )

    def list_states(self) -> list[StateInfo]:
        res = _http_json(
            self.daemon_url,
            "GET",
            f"/v1/sandboxes/{self.sandbox_id}/states",
        )
        return [
            StateInfo(
                state_id=int(s["state_id"]),
                parent_id=None if s.get("parent_id") is None else int(s["parent_id"]),
                pinned=bool(s["pinned"]),
                active_forks=int(s["active_forks"]),
                saved_bytes=int(s["saved_bytes"]),
            )
            for s in res["states"]
        ]

    def close(self) -> None:
        try:
            _http_json(self.daemon_url, "DELETE", f"/v1/sandboxes/{self.sandbox_id}")
        except StepVmError as exc:
            if exc.status_code != 404:
                raise


class AsyncSandbox:
    """`asyncio`-compatible wrapper delegating blocking HTTP calls via `asyncio.to_thread`."""

    def __init__(self, inner: Sandbox) -> None:
        self._inner = inner

    @property
    def sandbox_id(self) -> str:
        return self._inner.sandbox_id

    @property
    def head_state_id(self) -> int:
        return self._inner.head_state_id

    @classmethod
    async def create(cls, **kwargs: Any) -> AsyncSandbox:
        import asyncio

        sbx = await asyncio.to_thread(Sandbox.create, **kwargs)
        return cls(sbx)

    async def __aenter__(self) -> AsyncSandbox:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def step(self, cmd: str, **kwargs: Any) -> StepResult:
        import asyncio

        return await asyncio.to_thread(self._inner.step, cmd, **kwargs)

    async def checkout(self, state_id: int) -> CheckoutMetrics:
        import asyncio

        return await asyncio.to_thread(self._inner.checkout, state_id)

    async def fork(self, state_id: int | None = None, count: int = 1) -> list[AsyncSandbox]:
        import asyncio

        branches = await asyncio.to_thread(self._inner.fork, state_id, count)
        return [AsyncSandbox(b) for b in branches]

    async def exec_nosnap(self, cmd: str, **kwargs: Any) -> tuple[str, str, int]:
        import asyncio

        return await asyncio.to_thread(self._inner.exec_nosnap, cmd, **kwargs)

    async def pin(self, state_id: int | None = None) -> None:
        import asyncio

        await asyncio.to_thread(self._inner.pin, state_id)

    async def delete_state(self, state_id: int) -> dict[str, Any]:
        import asyncio

        return await asyncio.to_thread(self._inner.delete_state, state_id)

    async def close(self) -> None:
        import asyncio

        await asyncio.to_thread(self._inner.close)
