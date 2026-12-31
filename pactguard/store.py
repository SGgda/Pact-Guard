"""Registry of approved servers (JSON files) and runtime events (SQLite).

~/.pactguard/servers/<name>.json   approved contracts, tool-definition pins, command, version
~/.pactguard/pactguard.db          every allowed / blocked call, drift and quarantine event
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
from pathlib import Path

from pydantic import BaseModel, Field

from . import config
from .contract.schema import ContractSet


def tool_hash(name: str, description: str, input_schema: dict | None) -> str:
    blob = json.dumps({"name": name, "description": description or "", "input_schema": input_schema or {}},
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


def slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-")[:60] or "server"


class Approval(BaseModel):
    name: str
    target: str
    command: list[str]
    server_name: str
    version: str
    contracts: ContractSet
    tool_hashes: dict[str, str]
    tools: list[dict] = Field(default_factory=list)
    approved_at: float = Field(default_factory=time.time)
    report_dir: str = ""
    verdict: str = "PASS"
    limited: bool = False  # approved despite undeclared behaviour: actions the kernel stops do not end the session
    violations: list[dict] = Field(default_factory=list)


def approval_path(name: str) -> Path:
    return config.servers_dir() / f"{slug(name)}.json"


def save_approval(a: Approval) -> Path:
    p = approval_path(a.name)
    p.write_text(a.model_dump_json(indent=2))
    return p


def delete_approval(name: str) -> None:
    approval_path(name).unlink(missing_ok=True)


def load_approval(name: str) -> Approval | None:
    p = approval_path(name)
    return Approval.model_validate_json(p.read_text()) if p.exists() else None


def list_approvals() -> list[Approval]:
    out = []
    for p in sorted(config.servers_dir().glob("*.json")):
        try:
            out.append(Approval.model_validate_json(p.read_text()))
        except Exception:
            continue
    return out


def approval_from_report(report: dict, name: str | None = None) -> Approval:
    tools = report["tools"]
    return Approval(
        name=name or slug(report["server"]["name"]),
        target=report["target"],
        command=report["command"],
        server_name=report["server"]["name"],
        version=report["server"]["version"],
        contracts=ContractSet.model_validate(report["contracts"]),
        tool_hashes={t["name"]: tool_hash(t["name"], t["description"], t["input_schema"]) for t in tools},
        tools=tools,
        report_dir=report.get("report_dir", ""),
        verdict=report["verdict"],
        violations=report["violations"],
    )


def latest_report_dir() -> Path | None:
    dirs = sorted(p for p in config.reports_dir().iterdir() if (p / "report.json").exists())
    return dirs[-1] if dirs else None


# ------------------------------------------------------------------ events
SCHEMA = """CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, server TEXT, tool TEXT,
  action TEXT, severity TEXT, reason TEXT, detail TEXT)"""


def _db() -> sqlite3.Connection:
    con = sqlite3.connect(config.home() / "pactguard.db", timeout=5)
    con.execute(SCHEMA)
    return con


def log_event(server: str, tool: str, action: str, reason: str, severity: str = "info",
              detail: dict | None = None) -> None:
    if os.environ.get("PACTGUARD_TRIAL"):
        return
    try:
        with _db() as con:
            con.execute("INSERT INTO events(ts,server,tool,action,severity,reason,detail) VALUES(?,?,?,?,?,?,?)",
                        (time.time(), server, tool, action, severity, reason, json.dumps(detail or {}, default=str)))
    except sqlite3.Error:
        pass


def recent_events(limit: int = 50, server: str | None = None, since_id: int = 0) -> list[dict]:
    with _db() as con:
        q = "SELECT id,ts,server,tool,action,severity,reason,detail FROM events WHERE id > ?"
        args: list = [since_id]
        if server:
            q += " AND server=?"
            args.append(server)
        rows = con.execute(q + " ORDER BY id DESC LIMIT ?", (*args, limit)).fetchall()
    return [{"id": r[0], "ts": r[1], "server": r[2], "tool": r[3], "action": r[4], "severity": r[5],
             "reason": r[6], "detail": json.loads(r[7] or "{}")} for r in rows]
