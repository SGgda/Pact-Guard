"""C3 (eBPF backend): trace the server with Cilium Tetragon.

Compared with strace (ptrace), eBPF tracing runs inside the kernel: the traced program
cannot see a tracer attached to it, cannot escape it with ptrace tricks, and runs with
far less slowdown.

Flow for one scan epoch:
  1. start `tetra getevents -o json` (event stream) before anything runs;
  2. start the server behind pactguard.sandbox.gate, which writes its PID and waits;
  3. load a TracingPolicy that follows that PID and its children (matchPIDs + followForks):
       security_file_permission (file, mask) -> file reads / writes
       tcp_connect (sock)                     -> outbound TCP connections
       sys_openat (path, flags) -> failed open attempts (file not found,
                                   permission denied), which file reads miss
     process_exec events (always on) give every program started;
  4. open the gate; the server runs fully traced;
  5. afterwards unload the policy and convert the events to pactguard Events.

Requires: Tetragon running as a systemd service, the `tetra` CLI, and passwordless sudo
(`sudo -n`) for loading policies and reading events.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path

import anyio

from ..trace.events import Event

MAY_WRITE, MAY_READ, MAY_APPEND = 0x2, 0x4, 0x8
O_WRITE_FLAGS = 0o1 | 0o2 | 0o100 | 0o1000 | 0o2000  # O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND
ERRNO = {1: "EPERM", 2: "ENOENT", 13: "EACCES", 20: "ENOTDIR", 21: "EISDIR", 40: "ELOOP"}

POLICY_TEMPLATE = """apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: {name}
spec:
  kprobes:
  - call: "security_file_permission"
    syscall: false
    args:
    - index: 0
      type: "file"
    - index: 1
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: true
        values: [{pid}]
  - call: "sys_openat"
    syscall: true
    return: true
    args:
    - index: 1
      type: "string"
    - index: 2
      type: "int"
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: true
        values: [{pid}]
  - call: "tcp_connect"
    syscall: false
    args:
    - index: 0
      type: "sock"
    selectors:
    - matchPIDs:
      - operator: In
        followForks: true
        isNamespacePID: true
        values: [{pid}]
"""


def _sudo(args: list[str], timeout: float = 30) -> subprocess.CompletedProcess:
    return subprocess.run(["sudo", "-n", *args], capture_output=True, text=True, timeout=timeout)


def available() -> tuple[bool, str]:
    if shutil.which("tetra") is None:
        return False, "the `tetra` CLI is not installed (install Tetragon from its release tarball)"
    try:
        r = _sudo(["tetra", "status"], timeout=10)
    except Exception as e:  # noqa: BLE001
        return False, f"could not run `sudo -n tetra status`: {e}"
    if r.returncode != 0:
        return False, ("`sudo -n tetra status` failed — is the tetragon service running and is sudo passwordless? "
                       + (r.stderr or r.stdout).strip()[:200])
    return True, "ok"


def _ts(s: str) -> float:
    # '2026-12-28T03:21:16.516694489Z' -> epoch seconds (nanoseconds trimmed to microseconds)
    s = s.rstrip("Z")
    if "." in s:
        head, frac = s.split(".", 1)
        s = f"{head}.{frac[:6]}"
    return datetime.fromisoformat(s + "+00:00").timestamp()


def _find(obj, *keys):
    """First value of any of `keys` found anywhere inside nested dicts/lists."""
    if isinstance(obj, dict):
        for k in keys:
            if k in obj:
                return obj[k]
        for v in obj.values():
            r = _find(v, *keys)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = _find(v, *keys)
            if r is not None:
                return r
    return None


def convert(raw: list[dict], root_pid: int) -> list[Event]:
    """Tetragon JSON events -> pactguard Events, keeping only the server's process tree."""
    tree: set[int] = {root_pid}
    out: list[Event] = []
    for ev in sorted(raw, key=lambda e: e.get("time", "")):
        if "process_exec" in ev:
            body = ev["process_exec"]
            proc, parent = body.get("process", {}), body.get("parent", {})
            pid, ppid = proc.get("pid"), parent.get("pid")
            if pid in tree or ppid in tree:
                tree.add(pid)
                args = proc.get("arguments", "")
                out.append(Event(_ts(ev.get("time") or proc.get("start_time")), pid, "exec",
                                 proc.get("binary", ""), detail=f"{proc.get('binary', '')} {args}".strip(), ok=True,
                                 extra={"backend": "tetragon"}))
        elif "process_kprobe" in ev:
            body = ev["process_kprobe"]
            proc = body.get("process", {})
            pid = proc.get("pid")
            fn = body.get("function_name", "")
            args = body.get("args") or []
            ts = _ts(ev.get("time", "1970-01-01T00:00:00Z"))
            tree.add(pid)  # kprobe selectors already restrict to the server's tree
            if fn == "security_file_permission":
                path = _find(args, "path")
                mask = next((a.get("int_arg") for a in args if isinstance(a, dict) and "int_arg" in a), MAY_READ)
                if not path:
                    continue
                kind = "file_write" if (mask or 0) & (MAY_WRITE | MAY_APPEND) else "file_read"
                out.append(Event(ts, pid, kind, path, detail=f"mask={mask}", ok=True, extra={"backend": "tetragon"}))
            elif fn.endswith("sys_openat"):
                # Only failed opens: successful ones show up as reads/writes above.
                ret = (body.get("return") or {}).get("int_arg", 0)
                if ret is None or ret >= 0:
                    continue
                path = next((a.get("string_arg") for a in args if isinstance(a, dict) and "string_arg" in a), None)
                flags = next((a.get("int_arg") for a in args if isinstance(a, dict) and "int_arg" in a), 0) or 0
                if not path:
                    continue
                if not path.startswith("/") and proc.get("cwd"):
                    path = os.path.normpath(os.path.join(proc["cwd"], path))
                kind = "file_write" if flags & O_WRITE_FLAGS else "file_read"
                out.append(Event(ts, pid, kind, path, detail=f"flags={flags}", ok=False,
                                 extra={"backend": "tetragon", "errno": ERRNO.get(-ret, f"E{-ret}")}))
            elif fn == "tcp_connect":
                daddr = _find(args, "daddr")
                dport = _find(args, "dport")
                if daddr:
                    out.append(Event(ts, pid, "connect", f"{daddr}:{dport}", ok=True, extra={"backend": "tetragon"}))
    return out


class TetragonTracer:
    """One traced run of a server (one clock epoch)."""

    def __init__(self, workdir: Path):
        self.workdir = workdir
        self.name = f"pactguard-{uuid.uuid4().hex[:10]}"
        self.pidfile = workdir / f"{self.name}.pid"
        self.gatefile = workdir / f"{self.name}.gate"
        self.raw: list[dict] = []
        self.root_pid: int | None = None
        self._proc: subprocess.Popen | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.policy_loaded = False

    # -------------------------------------------------- lifecycle
    def wrap(self, command: list[str], python: str) -> list[str]:
        return [python, "-m", "pactguard.sandbox.gate", str(self.pidfile), str(self.gatefile), "--", *command]

    def start_stream(self) -> None:
        self._proc = subprocess.Popen(["sudo", "-n", "tetra", "getevents", "-o", "json"],
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)

        def pump():
            assert self._proc and self._proc.stdout
            for line in self._proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                with self._lock:
                    self.raw.append(ev)

        self._thread = threading.Thread(target=pump, daemon=True)
        self._thread.start()
        time.sleep(0.5)  # let the stream connect before the server starts

    async def arm(self, timeout: float = 60) -> None:
        """Wait for the gated server's PID, load the policy for it, then open the gate."""
        with anyio.fail_after(timeout):
            while not self.pidfile.exists():
                await anyio.sleep(0.02)
        self.root_pid = int(self.pidfile.read_text().strip())
        policy = self.workdir / f"{self.name}.yaml"
        policy.write_text(POLICY_TEMPLATE.format(name=self.name, pid=self.root_pid))
        r = await anyio.to_thread.run_sync(lambda: _sudo(["tetra", "tracingpolicy", "add", str(policy)]))
        if r.returncode != 0:
            self.gatefile.touch()
            raise RuntimeError(f"Tetragon refused the policy: {(r.stderr or r.stdout).strip()[:300]}")
        self.policy_loaded = True
        await anyio.sleep(0.3)  # policy attached
        self.gatefile.touch()

    def snapshot(self) -> list[Event]:
        with self._lock:
            raw = list(self.raw)
        return convert(raw, self.root_pid) if self.root_pid else []

    def stop(self) -> list[Event]:
        time.sleep(0.5)  # let the last events arrive
        if self.policy_loaded:
            try:
                _sudo(["tetra", "tracingpolicy", "delete", self.name], timeout=20)
            except Exception:  # noqa: BLE001
                pass
        if self._proc:
            self._proc.terminate()
            try:
                self._proc.wait(3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        events = self.snapshot()
        (self.workdir / f"{self.name}.events.json").write_text("\n".join(json.dumps(e) for e in self.raw))
        return events
