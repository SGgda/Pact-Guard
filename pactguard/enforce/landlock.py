"""C5 (portable backend): Linux Landlock, applied to the server before it starts.

Landlock lets an unprivileged process give up access to everything except an allowlist
of folders (kernel 5.13+) and TCP ports (kernel 6.7+). PactGuard compiles a server's
approved contracts into such an allowlist and starts the server under it, so a secret
outside the allowlist cannot even be opened.

Usage (internal): python -m pactguard.enforce.landlock <policy.json> -- <command...>
"""

from __future__ import annotations

import ctypes
import json
import os
import sys

SYS_CREATE, SYS_ADD_RULE, SYS_RESTRICT = 444, 445, 446  # same numbers on x86_64 and arm64
PR_SET_NO_NEW_PRIVS = 38
RULE_PATH_BENEATH, RULE_NET_PORT = 1, 2

FS = {
    "execute": 1 << 0, "write_file": 1 << 1, "read_file": 1 << 2, "read_dir": 1 << 3,
    "remove_dir": 1 << 4, "remove_file": 1 << 5, "make_char": 1 << 6, "make_dir": 1 << 7,
    "make_reg": 1 << 8, "make_sock": 1 << 9, "make_fifo": 1 << 10, "make_block": 1 << 11,
    "make_sym": 1 << 12, "refer": 1 << 13, "truncate": 1 << 14, "ioctl_dev": 1 << 15,
}
NET_BIND_TCP, NET_CONNECT_TCP = 1 << 0, 1 << 1
READ = FS["read_file"] | FS["read_dir"]
EXEC = FS["execute"]
WRITE = (FS["write_file"] | FS["remove_dir"] | FS["remove_file"] | FS["make_dir"] | FS["make_reg"]
         | FS["make_sym"] | FS["make_fifo"] | FS["make_sock"] | FS["truncate"])


class RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


class PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


class NetPortAttr(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


_libc = ctypes.CDLL(None, use_errno=True)


def abi_version() -> int:
    v = _libc.syscall(SYS_CREATE, None, ctypes.c_size_t(0), ctypes.c_uint32(1))
    return v if v > 0 else 0


def _handled_fs(abi: int) -> int:
    mask = 0
    for name, bit in FS.items():
        if name == "refer" and abi < 2 or name == "truncate" and abi < 3 or name == "ioctl_dev" and abi < 5:
            continue
        mask |= bit
    return mask


def apply(policy: dict) -> dict:
    """Restrict the current process. Returns a summary of what was enforced."""
    abi = abi_version()
    if abi == 0:
        return {"landlock": False, "reason": "kernel has no Landlock"}
    handled_fs = _handled_fs(abi)
    handled_net = (NET_BIND_TCP | NET_CONNECT_TCP) if (abi >= 4 and policy.get("restrict_tcp")) else 0
    attr = RulesetAttr(handled_fs, handled_net, 0)
    size = ctypes.sizeof(RulesetAttr) if abi >= 6 else 16
    fd = _libc.syscall(SYS_CREATE, ctypes.byref(attr), ctypes.c_size_t(size), ctypes.c_uint32(0))
    if fd < 0:
        return {"landlock": False, "reason": f"create_ruleset failed errno={ctypes.get_errno()}"}

    def allow(path: str, access: int) -> None:
        try:
            pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except OSError:
            return
        try:
            if not os.path.isdir(path):
                access &= FS["execute"] | FS["write_file"] | FS["read_file"] | FS["truncate"] | FS["ioctl_dev"]
            rule = PathBeneathAttr(access & handled_fs, pfd)
            _libc.syscall(SYS_ADD_RULE, ctypes.c_int(fd), ctypes.c_int(RULE_PATH_BENEATH), ctypes.byref(rule), ctypes.c_uint32(0))
        finally:
            os.close(pfd)

    for p in policy.get("read", []):
        allow(p, READ)
    for p in policy.get("exec", []):
        allow(p, READ | EXEC)
    for p in policy.get("write", []):
        allow(p, READ | WRITE)
    for p in ("/dev/null", "/dev/urandom", "/dev/random", "/dev/tty", "/dev/zero", "/dev/pts", "/dev/shm"):
        allow(p, READ | FS["write_file"] | (FS["ioctl_dev"] if abi >= 5 else 0))
    if handled_net:
        for port in policy.get("tcp_ports", []):
            rule = NetPortAttr(NET_CONNECT_TCP, int(port))
            _libc.syscall(SYS_ADD_RULE, ctypes.c_int(fd), ctypes.c_int(RULE_NET_PORT), ctypes.byref(rule), ctypes.c_uint32(0))

    if _libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        return {"landlock": False, "reason": "prctl(NO_NEW_PRIVS) failed"}
    if _libc.syscall(SYS_RESTRICT, ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
        return {"landlock": False, "reason": f"restrict_self failed errno={ctypes.get_errno()}"}
    os.close(fd)
    return {"landlock": True, "abi": abi, "tcp": bool(handled_net)}


def main(argv: list[str]) -> None:
    if len(argv) < 3 or "--" not in argv:
        sys.exit("usage: python -m pactguard.enforce.landlock <policy.json> -- <command...>")
    sep = argv.index("--")
    policy = json.loads(open(argv[1]).read())
    command = argv[sep + 1:]
    info = apply(policy)
    if policy.get("status_file"):
        try:
            with open(policy["status_file"], "w") as f:
                json.dump(info, f)
        except OSError:
            pass
    os.execvp(command[0], command)


if __name__ == "__main__":
    main(sys.argv)
