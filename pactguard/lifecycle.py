"""C7: approvals, rescans and behaviour diffs between versions (rug-pull detection)."""

from __future__ import annotations

import json
import os
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import store
from .scan import ScanResult, scan


@dataclass
class RescanResult:
    name: str
    approved_version: str
    new_version: str
    changed_tools: list[str] = field(default_factory=list)
    new_tools: list[str] = field(default_factory=list)
    removed_tools: list[str] = field(default_factory=list)
    new_behaviour: list[dict] = field(default_factory=list)
    gone_behaviour: list[dict] = field(default_factory=list)
    scan: ScanResult | None = None

    @property
    def verdict(self) -> str:
        if any(v["severity"] in ("critical", "high") for v in self.new_behaviour) or self.scan and self.scan.verdict == "FAIL":
            return "REJECT"
        if self.changed_tools or self.new_tools or self.new_behaviour or self.approved_version != self.new_version:
            return "REVIEW"
        return "UNCHANGED"

    def description_changes(self, approval: store.Approval) -> dict[str, tuple[str, str]]:
        old = {t["name"]: t["description"] for t in approval.tools}
        new = {t.name: t.description for t in (self.scan.tools if self.scan else [])}
        return {n: (old.get(n, ""), new.get(n, "")) for n in self.changed_tools + self.new_tools}


def _behaviour_key(v: dict) -> tuple:
    return (v["tool"], v["category"], os.path.basename(v["target"]) if v["category"] in ("secret_read",) else v["target"])


def rescan(name: str, *, fuzz: str = "guided", time_shifts: list[str] | None = None, budget: int = 12) -> RescanResult:
    approval = store.load_approval(name)
    if approval is None:
        raise SystemExit(f"No approved server named {name!r}. Approve one with `pactguard approve`.")
    # Behaviour is judged against the APPROVED contracts, not contracts re-derived from new text.
    result = scan(approval.command, target=approval.target, fuzz=fuzz, budget=budget,
                  time_shifts=time_shifts, contracts=approval.contracts)
    new_hashes = {t.name: store.tool_hash(t.name, t.description, t.input_schema) for t in result.tools}
    rr = RescanResult(name, approval.version, result.server_version, scan=result)
    for n, h in new_hashes.items():
        if n not in approval.tool_hashes:
            rr.new_tools.append(n)
        elif approval.tool_hashes[n] != h:
            rr.changed_tools.append(n)
    rr.removed_tools = [n for n in approval.tool_hashes if n not in new_hashes]
    old = {_behaviour_key(v): v for v in approval.violations}
    new = {_behaviour_key(v.to_dict()): v.to_dict() for v in result.violations}
    rr.new_behaviour = [v for k, v in new.items() if k not in old]
    rr.gone_behaviour = [v for k, v in old.items() if k not in new]
    return rr


# ------------------------------------------------------------------ client config install
def client_config_path(client: str) -> Path | None:
    home = Path.home()
    if client == "claude-desktop":
        mac = home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        return mac if sys.platform == "darwin" else home / ".config" / "Claude" / "claude_desktop_config.json"
    if client == "cursor":
        return home / ".cursor" / "mcp.json"
    return None


def install_entry(name: str, workspace: str | None = None) -> dict:
    exe = shutil.which("pactguard") or "pactguard"
    args = ["run", "--name", name]
    if workspace:
        args += ["--workspace", workspace]
    return {"command": exe, "args": args}


def install(name: str, client: str, workspace: str | None = None) -> str:
    approval = store.load_approval(name)
    if approval is None:
        raise SystemExit(f"No approved server named {name!r}.")
    entry = install_entry(name, workspace)
    if client == "claude-code":
        return "claude mcp add " + name + " -- " + " ".join([entry["command"], *entry["args"]])
    path = client_config_path(client)
    if path is None:
        raise SystemExit("client must be one of: claude-desktop, cursor, claude-code")
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.loads(path.read_text()) if path.exists() and path.read_text().strip() else {}
    if path.exists():
        shutil.copy(path, path.with_suffix(".json.pactguard-backup"))
    data.setdefault("mcpServers", {})[name] = entry
    path.write_text(json.dumps(data, indent=2))
    return str(path)
