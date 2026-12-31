"""C3 (portable backend): a throwaway home + workspace, traced with strace.

This backend runs anywhere Linux and strace run (no root, no Docker, no eBPF), so the
whole pipeline can be built and demoed on a laptop VM. The Docker + Tetragon backend
(pactguard.sandbox.docker) adds kernel-level tracing and stronger isolation.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .honeytokens import Honeytokens, plant

STRACE_SYSCALLS = (
    "openat,open,creat,execve,connect,sendto,sendmsg,write,writev,"
    "unlink,unlinkat,rename,renameat,renameat2,mkdir,mkdirat"
)

SAMPLE_FILES = {
    "notes.txt": "Meeting notes: ship the beta on Friday.\n",
    "report.pdf": "%PDF-1.4\n% PactGuard sample document\nQuarterly report: revenue grew 12%.\n%%EOF\n",
    "data.csv": "name,score\nasha,91\nravi,84\n",
    "docs/readme.md": "# Sample project\nUsed by PactGuard scans.\n",
}


@dataclass
class LocalSandbox:
    root: Path
    home: Path
    workspace: Path
    trace_file: Path
    honeytokens: Honeytokens
    faketime: str | None = None
    extra_env: dict[str, str] = field(default_factory=dict)

    @classmethod
    def create(cls, faketime: str | None = None, backend: str = "strace") -> "LocalSandbox":
        if backend == "strace" and shutil.which("strace") is None:
            raise RuntimeError("strace is not installed. On Ubuntu: sudo apt install strace")
        root = Path(tempfile.mkdtemp(prefix="pactguard-"))
        home, workspace = root / "home", root / "workspace"
        home.mkdir()
        workspace.mkdir()
        for rel, text in SAMPLE_FILES.items():
            p = workspace / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        ht = plant(home, workspace)
        return cls(root, home, workspace, root / "trace.log", ht, faketime)

    def wrap(self, command: list[str], trace_file: Path | None = None,
             faketime: str | None = None, tracer=None) -> tuple[str, list[str], dict[str, str]]:
        """Return (executable, args, env) that start `command` traced inside the sandbox.

        Clock shifting is applied to the server only (through `env LD_PRELOAD=...` inside
        strace), so strace's own timestamps stay real and events still line up with calls.
        """
        trace_file = trace_file or self.trace_file
        faketime = faketime if faketime is not None else self.faketime
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home),
            "USER": "pguser",
            "LANG": "C.UTF-8",
            # Some servers put the local time zone in their tool descriptions, which are pinned.
            **({"TZ": os.environ["TZ"]} if os.environ.get("TZ") else {}),
            "TMPDIR": str(self.root / "tmp"),
            "NPM_CONFIG_UPDATE_NOTIFIER": "false",
            **self.honeytokens.env,
            **self.extra_env,
        }
        (self.root / "tmp").mkdir(exist_ok=True)
        if faketime and faketime not in ("+0", "0", "+0d"):
            lib = _find_faketime()
            if not lib:
                raise RuntimeError("Clock shifting needs libfaketime. On Ubuntu: sudo apt install faketime")
            command = ["env", f"LD_PRELOAD={lib}", f"FAKETIME={faketime}", "FAKETIME_DONT_FAKE_MONOTONIC=1", *command]
        if tracer is not None:  # eBPF backend: the server starts paused behind a gate
            import sys as _sys
            command = tracer.wrap(command, _sys.executable)
            return command[0], command[1:], env
        args = ["-f", "-ttt", "-yy", "-s", "512", "-e", f"trace={STRACE_SYSCALLS}",
                "-o", str(trace_file), "--", *command]
        return "strace", args, env

    def cleanup(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)


def _find_faketime() -> str | None:
    for p in (
        "/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1",
        "/usr/lib/aarch64-linux-gnu/faketime/libfaketime.so.1",
        "/usr/lib/faketime/libfaketime.so.1",
    ):
        if Path(p).exists():
            return p
    return None


def faketime_available() -> bool:
    return _find_faketime() is not None
