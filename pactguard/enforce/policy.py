"""C5: compile a server's approved contracts into an enforcement policy.

The portable policy is a Landlock allowlist (folders + TCP ports). The Docker backend
(M4) compiles the same contracts into mounts, a seccomp profile and an egress allowlist.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from ..contract.schema import ContractSet

SYSTEM_READ = ["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin", "/etc", "/opt", "/nix", "/proc", "/sys",
               "/run", "/var/lib", "/snap"]
HOME_CACHES = [".npm", ".cache", ".local/share/uv", ".local/lib", ".local/bin", ".nvm", ".pyenv", ".bun",
               ".cargo", ".node-gyp"]
SECRET_FILES = [
    ".aws/credentials", ".aws/config", ".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa", ".ssh/id_dsa",
    ".config/gh/hosts.yml", ".netrc", ".git-credentials", ".docker/config.json", ".kube/config",
    ".npmrc", ".pypirc", ".gnupg/secring.gpg", ".config/gcloud/credentials.db",
    ".azure/accessTokens.json", ".env",
]


def _glob_root(glob: str) -> str | None:
    """'/home/u/proj/**/*.pdf' -> '/home/u/proj' (Landlock works on folder trees)."""
    parts = []
    for part in glob.split("/"):
        if any(ch in part for ch in "*?["):
            break
        parts.append(part)
    root = "/".join(parts) or "/"
    return root if root != "/" else None


def compile_policy(cs: ContractSet, command: list[str], workspace: str, home: str,
                   tmpdir: str | None = None) -> dict:
    """tmpdir: a private temp folder for the server (it gets TMPDIR=tmpdir); /tmp itself stays closed."""
    read: set[str] = set(SYSTEM_READ)
    write: set[str] = {tmpdir or "/tmp", "/dev/shm"}
    exec_paths: set[str] = set()
    for c in cs.contracts.values():
        c = c.expand(workspace, home)
        for g in c.files.read:
            r = _glob_root(g)
            if r:
                read.add(r)
        for g in c.files.write:
            r = _glob_root(g)
            if r:
                write.add(r)
    spawn = any(c.processes.spawn for c in cs.contracts.values())
    for d in HOME_CACHES:
        write.add(os.path.join(home, d))
    for a in command:
        p = Path(a)
        if p.is_absolute() and p.exists():
            read.add(str(p.parent if p.is_file() else p))
    read.update({sys.prefix, sys.base_prefix})
    # Program execution: the interpreter chain needed to start the server itself, plus either
    # the programs the contracts name, or everything in system folders if a tool may run
    # unnamed programs.
    first = shutil.which(command[0]) or command[0]
    for cand in {first, os.path.realpath(first)}:
        exec_paths.add(cand)
    try:
        head = open(os.path.realpath(first), "rb").read(256)
        if head.startswith(b"#!"):
            interp = head[2:].split(b"\n")[0].split()
            for tok in interp[:2]:
                t = tok.decode()
                w = shutil.which(t) or t
                exec_paths.update({w, os.path.realpath(w)})
    except OSError:
        pass
    spawners = [c for c in cs.contracts.values() if c.processes.spawn]
    if spawners and all(c.processes.programs for c in spawners):
        for prog in {p for c in spawners for p in c.processes.programs}:
            w = shutil.which(prog)
            if w:
                exec_paths.update({w, os.path.realpath(w)})
            for helper in (f"/usr/lib/{prog}-core", f"/usr/libexec/{prog}-core"):
                if os.path.isdir(helper):
                    exec_paths.add(helper)
    elif spawn:
        exec_paths.update(["/usr", "/bin", "/sbin", "/opt", "/nix"])
    if os.path.basename(command[0]) in ("npx", "npm", "uvx", "uv", "env"):
        exec_paths.update(["/usr", "/bin", "/opt", "/nix"])  # launchers need a shell
    # The kernel opens the ELF dynamic loader with exec rights when starting any program.
    import glob as _glob
    for pat in ("/lib*/ld-linux*.so*", "/lib/*-linux-gnu*/ld-linux*.so*", "/usr/lib*/ld-linux*.so*",
                "/usr/lib/*-linux-gnu*/ld-linux*.so*", "/lib/ld-musl*.so*"):
        for f in _glob.glob(pat):
            exec_paths.update({f, os.path.realpath(f)})
    hosts = [h for c in cs.contracts.values() for h in c.network.hosts]
    ports: set[int] = set()
    for h in hosts:
        if ":" in h and h.rsplit(":", 1)[1].isdigit():
            ports.add(int(h.rsplit(":", 1)[1]))
        else:
            ports.update({80, 443})
    return {
        "read": sorted(read - write),
        "write": sorted(write),
        "exec": sorted(p for p in exec_paths if p),
        "restrict_tcp": True,
        "tcp_ports": sorted(ports),
        "network_hosts": sorted(set(hosts)),
        "spawn": spawn,
    }
