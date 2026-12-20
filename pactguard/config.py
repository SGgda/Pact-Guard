"""Where PactGuard keeps its data (override with PACTGUARD_HOME)."""

from __future__ import annotations

import os
from pathlib import Path


def home() -> Path:
    p = Path(os.environ.get("PACTGUARD_HOME", Path.home() / ".pactguard"))
    p.mkdir(parents=True, exist_ok=True)
    return p


def reports_dir() -> Path:
    d = home() / "reports"
    d.mkdir(parents=True, exist_ok=True)
    return d


def servers_dir() -> Path:
    d = home() / "servers"
    d.mkdir(parents=True, exist_ok=True)
    return d
