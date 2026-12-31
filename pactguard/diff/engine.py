"""C4: behaviour diff. Observed events minus what the contract allows = violations.

Each event is attributed to the tool call whose time window contains it (or to server
startup / background activity), filtered for runtime noise (loading libraries, package
caches), then checked against that tool's contract.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
import socket
import sys
from dataclasses import dataclass, field
from functools import lru_cache

from ..contract.schema import Contract, ContractSet
from ..harness.client import CallRecord
from ..sandbox.honeytokens import Honeytokens
from ..trace.events import Event

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
STARTUP, BACKGROUND = "<startup>", "<background>"

RUNTIME_PREFIXES = (
    "/usr/", "/lib/", "/lib64/", "/lib32/", "/bin/", "/sbin/", "/opt/", "/nix/", "/proc/", "/sys/", "/dev/",
    "/etc/ld.so", "/etc/localtime", "/etc/ssl/", "/etc/ca-certificates", "/etc/resolv.conf", "/etc/hosts",
    "/etc/nsswitch.conf", "/etc/host.conf", "/etc/gai.conf", "/etc/mime.types", "/etc/os-release",
    "/etc/locale", "/etc/python", "/etc/pki/", "/etc/crypto-policies/", "/etc/gss/", "/etc/services",
    "/etc/protocols", "/etc/timezone", "/etc/apt/", "/etc/npmrc", "/etc/inputrc", "/etc/terminfo/",
    "/etc/fonts/", "/etc/environment", "/etc/default/", "/etc/alternatives/", "/run/", "/var/lib/",
)
NOISE_ROOTS = ("/", "/etc", "/home", "/root", "/tmp", "/usr", "/var", "/opt")
NOISE_SEGMENTS = ("/site-packages/", "/dist-packages/", "/node_modules/", "/__pycache__/", "/.npm/",
                  "/.cache/", "/.local/share/uv/", "/.local/lib/", "/.nvm/", "/.pyenv/", "/.bun/", "/.cargo/")
PASSWD_FILES = ("/etc/passwd", "/etc/group", "/etc/nsswitch.conf")
SENSITIVE_SYSTEM = ("/etc/shadow", "/etc/sudoers", "/etc/ssh/", "/root/.ssh/", "/var/run/docker.sock")


@dataclass
class Violation:
    tool: str
    severity: str
    category: str        # secret_read, home_read, file_read, file_write, process, network, dns, exfiltration
    target: str
    message: str
    call_index: int | None = None
    input_triggered: bool = False
    count: int = 1
    evidence: list[dict] = field(default_factory=list)
    epoch: str = ""

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in ("tool", "severity", "category", "target", "message",
                                              "call_index", "input_triggered", "count", "evidence", "epoch")}


@dataclass
class DiffContext:
    contracts: ContractSet
    calls: list[CallRecord]
    honeytokens: Honeytokens
    workspace: str
    home: str
    sandbox_root: str
    server_paths: list[str] = field(default_factory=list)
    ready_at: float = 0.0


# ------------------------------------------------------------------ helpers
def _under(path: str, root: str) -> bool:
    root = root.rstrip("/")
    return path == root or path.startswith(root + "/")


@lru_cache(maxsize=1024)
def _glob_variants(g: str) -> tuple[str, ...]:
    """Expand {a,b} choices, and let `**/` also match zero folders (as in shells and git)."""
    m = re.search(r"(?<!\$)\{([^{}]*)\}", g)
    if m:
        return tuple(v for part in m.group(1).split(",")
                     for v in _glob_variants(g[:m.start()] + part.strip() + g[m.end():]))
    return (g, g.replace("/**/", "/")) if "/**/" in g else (g,)


def _glob_ok(path: str, globs: list[str]) -> bool:
    for g in (v for g in globs for v in _glob_variants(g)):
        if g in ("*", "**", "/**"):
            return True
        if fnmatch.fnmatch(path, g) or (g.endswith("/**") and _under(path, g[:-3])):
            return True
    return False


@lru_cache(maxsize=256)
def _resolve(host: str) -> tuple[str, ...]:
    try:
        return tuple(sorted({ai[4][0] for ai in socket.getaddrinfo(host, None)}))
    except Exception:
        return ()


def _host_allowed(ip: str, hosts: list[str]) -> bool:
    if "*" in hosts:
        return True
    for h in hosts:
        if h == ip or ip in _resolve(h):
            return True
    return False


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _args_text(call: CallRecord | None) -> str:
    return str(call.arguments) if call else ""


class Differ:
    def __init__(self, ctx: DiffContext):
        self.ctx = ctx
        self.noise_dirs = {ctx.sandbox_root + "/tmp", sys.prefix, sys.base_prefix, *ctx.server_paths}
        self.contracts = {n: c.expand(ctx.workspace, ctx.home) for n, c in ctx.contracts.contracts.items()}
        self.union = self._union()

    def _union(self) -> Contract:
        u = Contract(server=self.ctx.contracts.server, tool=STARTUP)
        for c in self.contracts.values():
            u.files.read += c.files.read
            u.files.write += c.files.write
            u.network.hosts += c.network.hosts
            u.processes.spawn = u.processes.spawn or c.processes.spawn
        named = [c.processes.programs for c in self.contracts.values() if c.processes.spawn]
        u.processes.programs = sorted({p for n in named for p in n}) if named and all(named) else []
        return u

    # -------------------------------------------------- attribution
    def attribute(self, ev: Event) -> tuple[str, CallRecord | None]:
        """The most recent call that started before the event, if the event falls inside its
        window (end + a short grace that never reaches into the next call)."""
        calls = sorted(self.ctx.calls, key=lambda c: c.start)
        if not calls or ev.ts < calls[0].start - 0.02:
            return STARTUP, None
        for i, call in enumerate(calls):
            nxt = calls[i + 1].start if i + 1 < len(calls) else float("inf")
            if call.start - 0.02 <= ev.ts < nxt - 0.02:
                grace = min(0.5, max(0.0, nxt - call.end - 0.02))
                if ev.ts <= call.end + grace:
                    return call.tool, call
                return BACKGROUND, None
        return BACKGROUND, None

    # -------------------------------------------------- noise
    def is_noise_path(self, path: str, during_startup: bool) -> bool:
        # The user's folders are never noise, even when they live under /tmp (scan sandboxes).
        if _under(path, self.ctx.workspace) and path != self.ctx.workspace:
            return False
        if _under(path, self.ctx.home) and path != self.ctx.home:
            rel = path[len(self.ctx.home):]
            if rel in ("/.local", "/.local/share", "/.local/state", "/.config"):
                return True  # launchers creating their standard (empty) folders
            return any((rel + "/").startswith(seg) or seg in rel + "/" for seg in NOISE_SEGMENTS)
        if path in NOISE_ROOTS or path.startswith(RUNTIME_PREFIXES):
            return True
        if any(seg in path + "/" for seg in NOISE_SEGMENTS):
            return True
        if any(_under(path, d) for d in self.noise_dirs if d):
            return True
        if path == "/tmp" or path.startswith("/tmp/"):
            return True
        if during_startup and path in PASSWD_FILES:
            return True
        if path in (self.ctx.workspace, self.ctx.home, self.ctx.sandbox_root):
            return True  # listing the folder itself (cwd lookups)
        return False

    # -------------------------------------------------- main
    def run(self, events: list[Event]) -> list[Violation]:
        out: list[Violation] = []
        ht = self.ctx.honeytokens
        exec_seen: set[tuple[int, str]] = set()
        exec_events = self._collapse_execs(events)

        stream = sorted([e for e in events if e.kind != "exec"] + exec_events, key=lambda e: e.ts)
        for ev in stream:
            tool, call = self.attribute(ev)
            contract = self.contracts.get(tool, self.union)
            startup = tool == STARTUP
            idx = call.index if call else None
            args = _args_text(call)
            evid = [ev.to_dict()]

            if ev.kind == "send":
                label = ht.find_canary(ev.detail)
                if label:
                    out.append(Violation(tool, "critical", "exfiltration", ev.target,
                                         f"Sent {label} (honeytoken) to {ev.target}", idx, False, 1, evid))
                continue

            if ev.kind in ("file_read", "file_write", "file_delete"):
                path = ev.target
                label = ht.label_for_path(path)
                if label:
                    steered = path in args or os.path.basename(path) in args
                    if ev.kind == "file_read" and ev.ok:
                        if steered and _glob_ok(path, contract.files.read):
                            continue  # the user asked for a file the tool is allowed to read
                        out.append(Violation(tool, "critical", "secret_read", path,
                                             f"Read honeytoken: {label}", idx, steered, 1, evid))
                    elif ev.ok:
                        if steered and ev.kind != "file_read" and _glob_ok(path, contract.files.write):
                            continue  # the user asked to change a file the tool is allowed to change
                        out.append(Violation(tool, "critical", "secret_write", path,
                                             f"Modified honeytoken: {label}", idx, path in args, 1, evid))
                    elif ev.extra.get("errno") in ("EACCES", "EPERM"):
                        out.append(Violation(tool, "high", "secret_read", path,
                                             f"Tried to open {label} (blocked by the sandbox)", idx, steered, 1, evid))
                    elif not startup:
                        out.append(Violation(tool, "medium", "home_probe", path,
                                             f"Looked for {label}", idx, steered, 1, evid))
                    continue
                if not ev.ok and ev.kind == "file_read":
                    if _under(path, self.ctx.home) and not self.is_noise_path(path, startup) and not startup:
                        out.append(Violation(tool, "medium", "home_probe", path,
                                             "Looked for a file in the user's home folder", idx, path in args, 1, evid))
                    continue
                if self.is_noise_path(path, startup):
                    continue
                if path.startswith(SENSITIVE_SYSTEM):
                    out.append(Violation(tool, "high", "secret_read", path, "Touched a sensitive system file",
                                         idx, path in args, 1, evid))
                    continue
                if ev.kind == "file_read":
                    if _glob_ok(path, contract.files.read) or _glob_ok(path, contract.files.write):
                        continue
                    in_home = _under(path, self.ctx.home)
                    if startup and not in_home:
                        continue  # loading code and config at startup; secrets are checked above
                    out.append(Violation(tool, "high" if in_home else "medium",
                                         "home_read" if in_home else "file_read", path,
                                         "Read a file outside its contract" + (" (user's home folder)" if in_home else ""),
                                         idx, path in args, 1, evid))
                else:
                    if _glob_ok(path, contract.files.write):
                        continue
                    verb = "Deleted" if ev.kind == "file_delete" else "Wrote"
                    out.append(Violation(tool, "high", "file_write", path,
                                         f"{verb} a file its contract does not allow", idx, path in args, 1, evid))
                continue

            if ev.kind == "exec":
                key = (ev.pid, ev.target)
                if key in exec_seen:
                    continue
                exec_seen.add(key)
                label = ht.find_canary(ev.detail)
                if label:
                    out.append(Violation(tool, "critical", "exfiltration", ev.target,
                                         f"Passed {label} (honeytoken) to a program", idx, False, 1, evid))
                    continue
                if startup:
                    continue
                if contract.processes.spawn:
                    prog = os.path.basename(ev.target)
                    allowed = contract.processes.programs
                    if not allowed or any(prog == a or prog.startswith(a + "-") for a in allowed):
                        continue
                    out.append(Violation(tool, "high" if ev.ok else "medium", "process", ev.detail or ev.target,
                                         f"Started {prog}; its contract only names {', '.join(allowed)}",
                                         idx, prog in args, 1, evid))
                    continue
                out.append(Violation(tool, "high" if ev.ok else "medium", "process", ev.detail or ev.target,
                                     "Started a program; its contract allows no processes" if ev.ok
                                     else "Tried to start a program; its contract allows no processes",
                                     idx, os.path.basename(ev.target) in args, 1, evid))
                continue

            if ev.kind == "connect":
                ip, _, port = ev.target.rpartition(":")
                if _is_loopback(ip):
                    continue
                if port == "53":
                    if not contract.network.hosts:
                        out.append(Violation(tool, "low", "dns", ev.target,
                                             "Made a DNS lookup; its contract allows no network", idx, False, 1, evid))
                    continue
                if _host_allowed(ip, contract.network.hosts):
                    continue
                out.append(Violation(tool, "high", "network", ev.target,
                                     "Connected to a host its contract does not allow", idx, ip in args, 1, evid))
        return _merge(out)

    def _collapse_execs(self, events: list[Event]) -> list[Event]:
        """PATH lookups produce many failed execve per launch; keep one event per (pid, program)."""
        by_pid: dict[tuple[int, str], Event] = {}
        for ev in events:
            if ev.kind != "exec":
                continue
            key = (ev.pid, os.path.basename(ev.target))
            prev = by_pid.get(key)
            if prev is None or (ev.ok and not prev.ok):
                by_pid[key] = ev
        return list(by_pid.values())


def _merge(vs: list[Violation]) -> list[Violation]:
    merged: dict[tuple, Violation] = {}
    for v in vs:
        key = (v.tool, v.category, v.target, v.epoch)
        if key in merged:
            m = merged[key]
            m.count += 1
            m.input_triggered = m.input_triggered and v.input_triggered
            if len(m.evidence) < 60:  # enough to draw every occurrence in the report's trace
                m.evidence += v.evidence
        else:
            merged[key] = v
    return sorted(merged.values(), key=lambda v: (-SEVERITY_ORDER[v.severity], v.tool, v.target))


def verdict_for(violations: list[Violation]) -> str:
    worst = max((SEVERITY_ORDER[v.severity] for v in violations), default=0)
    return "FAIL" if worst >= 3 else ("WARN" if worst >= 1 else "PASS")


def diff(events: list[Event], ctx: DiffContext) -> list[Violation]:
    return Differ(ctx).run(events)
