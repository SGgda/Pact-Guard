"""Backend-neutral behaviour events. Both the strace and Tetragon backends produce these."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Kind = Literal["file_read", "file_write", "file_delete", "exec", "connect", "send"]


@dataclass
class Event:
    ts: float
    pid: int
    kind: Kind
    target: str                 # path, program, "ip:port" or "host:port"
    detail: str = ""            # flags, argv, data excerpt
    ok: bool = True             # syscall succeeded
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"ts": self.ts, "pid": self.pid, "kind": self.kind, "target": self.target,
                "detail": self.detail, "ok": self.ok, **({"extra": self.extra} if self.extra else {})}
