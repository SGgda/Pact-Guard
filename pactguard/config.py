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


def examples_dir() -> Path:
    """Bundled demo servers: inside the package when installed, examples/servers in a checkout."""
    packaged = Path(__file__).parent / "_examples"
    return packaged if packaged.exists() else Path(__file__).resolve().parents[1] / "examples" / "servers"


def default_workspace() -> Path:
    """The one folder approved servers may use unless the user picks another."""
    return Path(os.environ.get("PACTGUARD_HOST_WORKSPACE") or Path.home() / "PactGuard")
