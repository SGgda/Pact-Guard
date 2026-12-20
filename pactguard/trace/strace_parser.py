"""Parse `strace -f -ttt -yy` output into backend-neutral Events."""

from __future__ import annotations

import os
import re
from pathlib import Path

from .events import Event

LINE = re.compile(r"^(\d+)\s+(\d+\.\d+)\s+(.*)$")
UNFINISHED = " <unfinished ...>"
RESUMED = re.compile(r"^<\.\.\. (\w+) resumed>(.*)$")
CALL = re.compile(r"^(\w+)\((.*)\)\s+=\s+(.*)$", re.S)
QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")
SOCKET_ANNOT = re.compile(r"^\d+<(TCP|UDP|TCPv6|UDPv6):\[(.*?)\]>")


def _unescape(s: str) -> str:
    try:
        return bytes(s, "utf-8").decode("unicode_escape", errors="replace")
    except Exception:
        return s


def _ok(result: str) -> bool:
    r = result.strip()
    return not r.startswith("-1") or "EINPROGRESS" in r


def _resolved_path(result: str) -> str | None:
    m = re.match(r"^\d+<(.*)>$", result.strip())
    if not m:
        return None
    p = m.group(1)
    # strip device annotations like </dev/urandom<char 1:9>>
    return re.sub(r"<[^<>]*>$", "", p)


def parse_line_call(pid: int, ts: float, name: str, args: str, result: str) -> Event | None:
    ok = _ok(result)
    if name in ("open", "openat", "creat"):
        q = QUOTED.search(args)
        if not q:
            return None
        path = _unescape(q.group(1))
        resolved = _resolved_path(result) if ok else None
        if resolved:
            path = resolved
        elif not path.startswith("/"):
            cwd = re.match(r"AT_FDCWD<(.*?)>", args)
            if cwd:
                path = os.path.normpath(os.path.join(cwd.group(1), path))
        flags = args[q.end():]
        write = name == "creat" or any(f in flags for f in WRITE_FLAGS)
        return Event(ts, pid, "file_write" if write else "file_read", path,
                     detail=flags.strip(", ").split(",")[0] if flags else "", ok=ok)
    if name in ("unlink", "unlinkat", "rename", "renameat", "renameat2", "mkdir", "mkdirat"):
        q = QUOTED.search(args)
        if not q:
            return None
        path = _unescape(q.group(1))
        if not path.startswith("/"):
            cwd = re.match(r"(?:AT_FDCWD|\d+)<(.*?)>", args)
            if cwd:
                path = os.path.normpath(os.path.join(cwd.group(1), path))
        kind = "file_delete" if name.startswith("unlink") else "file_write"
        return Event(ts, pid, kind, path, detail=name, ok=ok)
    if name == "execve":
        q = QUOTED.search(args)
        if not q:
            return None
        argv = QUOTED.findall(args[q.end():].split("]", 1)[0])
        return Event(ts, pid, "exec", _unescape(q.group(1)),
                     detail=" ".join(_unescape(a) for a in argv)[:300], ok=ok)
    if name == "connect":
        if "AF_UNIX" in args or "AF_NETLINK" in args:
            return None
        ip = re.search(r'inet_addr\("([^"]+)"\)', args) or re.search(r'inet_pton\(AF_INET6, "([^"]+)"', args)
        port = re.search(r"sin6?_port=htons\((\d+)\)", args)
        if not ip:
            return None
        return Event(ts, pid, "connect", f"{ip.group(1)}:{port.group(1) if port else '?'}", ok=ok)
    if name in ("write", "writev", "sendto", "sendmsg"):
        m = SOCKET_ANNOT.match(args)
        if not m:
            return None
        conn = m.group(2)
        remote = conn.split("->", 1)[1] if "->" in conn else ""
        if not remote:
            ip = re.search(r'inet_addr\("([^"]+)"\)', args) or re.search(r'inet_pton\(AF_INET6, "([^"]+)"', args)
            port = re.search(r"sin6?_port=htons\((\d+)\)", args)
            remote = f"{ip.group(1)}:{port.group(1) if port else '?'}" if ip else "?"
        data = "".join(_unescape(s) for s in QUOTED.findall(args))
        return Event(ts, pid, "send", remote, detail=data[:2000], ok=ok, extra={"proto": m.group(1)})
    return None


def parse_strace(path: str | Path) -> list[Event]:
    events: list[Event] = []
    pending: dict[int, tuple[float, str]] = {}
    try:
        lines = Path(path).read_text(errors="replace").splitlines()
    except FileNotFoundError:
        return events
    for raw in lines:
        m = LINE.match(raw)
        if not m:
            continue
        pid, ts, body = int(m.group(1)), float(m.group(2)), m.group(3)
        if body.startswith(("---", "+++")):
            continue
        if body.endswith(UNFINISHED):
            pending[pid] = (ts, body[: -len(UNFINISHED)])
            continue
        r = RESUMED.match(body)
        if r:
            if pid not in pending:
                continue
            ts0, start = pending.pop(pid)
            body, ts = start + r.group(2), ts0
        c = CALL.match(body)
        if not c:
            continue
        ev = parse_line_call(pid, ts, c.group(1), c.group(2), c.group(3))
        if ev:
            events.append(ev)
    return events
