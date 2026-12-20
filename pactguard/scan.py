"""`pactguard scan`: extract contracts, exercise every tool in the traced sandbox, diff."""

from __future__ import annotations

import json
import os
import re
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path

import anyio

from .contract import ContractSet, extract_contracts
from .diff import DiffContext, Violation, diff, verdict_for
from .fuzz import probes_for
from .harness import CallRecord, ToolInfo, open_session
from .llm import LLM
from .sandbox import LocalSandbox
from .trace import parse_strace

PACTGUARD_HOME = Path(os.environ.get("PACTGUARD_HOME", Path.home() / ".pactguard"))


@dataclass
class ScanResult:
    target: str
    command: list[str]
    server_name: str
    server_version: str
    fuzz: str
    llm: str
    started: float
    duration: float
    tools: list[ToolInfo]
    contracts: ContractSet
    calls: list[CallRecord]
    violations: list[Violation]
    event_count: int
    tool_verdicts: dict[str, str] = field(default_factory=dict)
    verdict: str = "PASS"
    error: str = ""
    report_dir: str = ""

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "command": self.command,
            "server": {"name": self.server_name, "version": self.server_version},
            "fuzz": self.fuzz,
            "llm": self.llm,
            "started": self.started,
            "duration_s": round(self.duration, 2),
            "verdict": self.verdict,
            "tool_verdicts": self.tool_verdicts,
            "tools": [t.to_dict() for t in self.tools],
            "contracts": self.contracts.model_dump(mode="json"),
            "calls": [c.to_dict() for c in self.calls],
            "violations": [v.to_dict() for v in self.violations],
            "event_count": self.event_count,
            "error": self.error,
        }


def resolve_target(target: str, extra: list[str] | None = None) -> list[str]:
    """npm:<pkg>  pypi:<pkg>  a .py/.js file  or a full command."""
    extra = extra or []
    if target.startswith("npm:"):
        return ["npx", "-y", target[4:], *extra]
    if target.startswith("pypi:"):
        return ["uvx", target[5:], *extra]
    if target.endswith(".py") and Path(target).exists():
        return [shutil.which("python3") or "python3", str(Path(target).resolve()), *extra]
    if target.endswith((".js", ".mjs")) and Path(target).exists():
        return ["node", str(Path(target).resolve()), *extra]
    return [target, *extra]


def _server_paths(command: list[str]) -> list[str]:
    paths = []
    for a in command:
        p = Path(a)
        if p.is_absolute() and p.exists():
            paths.append(str(p.parent if p.is_file() else p))
    return paths


async def scan_async(command: list[str], *, target: str | None = None, fuzz: str = "guided", budget: int = 12,
                     faketime: str | None = None, llm: LLM | None = None,
                     contracts: ContractSet | None = None, call_timeout: float = 10.0,
                     keep_sandbox: bool = False) -> ScanResult:
    llm = llm or LLM()
    sb = LocalSandbox.create(faketime=faketime)
    exe, args, env = sb.wrap(command)
    started = time.time()
    tools: list[ToolInfo] = []
    calls: list[CallRecord] = []
    name, version, error = target or command[0], "unknown", ""
    cs = contracts
    try:
        with anyio.fail_after(600):
            async with open_session(exe, args, env, str(sb.workspace), str(sb.root / "server-stderr.log")) as s:
                name, version = s.server_name, s.server_version
                tools = await s.list_tools()
                if cs is None:
                    cs = extract_contracts(name, version, [t.to_dict() for t in tools], llm)
                if fuzz == "agent":
                    from .fuzz.agent import run_agent
                    await run_agent(s, tools, cs, sb, llm, budget=budget, call_timeout=call_timeout)
                else:
                    for t in tools:
                        contract = cs.get(t.name)
                        if contract is None:
                            continue
                        for p in probes_for(fuzz, t.input_schema, contract, str(sb.workspace), str(sb.home), budget):
                            await s.call(t.name, p.arguments, timeout=call_timeout, strategy=p.strategy, note=p.note)
                            await anyio.sleep(0.05)
                calls = s.calls
    except BaseException as e:  # noqa: BLE001
        if isinstance(e, (KeyboardInterrupt, SystemExit)):
            raise
        error = f"{type(e).__name__}: {e}"
        stderr = sb.root / "server-stderr.log"
        if stderr.exists():
            tail = stderr.read_text(errors="replace")[-800:]
            if tail.strip():
                error += f"\nserver stderr:\n{tail}"
    await anyio.sleep(0.2)
    events = parse_strace(sb.trace_file)
    cs = cs or ContractSet(server=name, version=version)
    ctx = DiffContext(cs, calls, sb.honeytokens, str(sb.workspace), str(sb.home), str(sb.root),
                      server_paths=_server_paths(command))
    violations = diff(events, ctx)
    tool_verdicts = {t.name: verdict_for([v for v in violations if v.tool == t.name]) for t in tools}
    other = [v for v in violations if v.tool not in tool_verdicts]
    if other:
        tool_verdicts["(server, outside tool calls)"] = verdict_for(other)
    verdict = verdict_for(violations) if not error or calls else "ERROR"
    result = ScanResult(target or " ".join(command), command, name, version, fuzz, llm.name, started,
                        time.time() - started, tools, cs, calls, violations, len(events),
                        tool_verdicts, verdict, error)
    result.report_dir = str(save_report(result, sb))
    if not keep_sandbox:
        sb.cleanup()
    return result


def scan(command: list[str], **kw) -> ScanResult:
    return anyio.run(lambda: scan_async(command, **kw))


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", s).strip("-")[:60] or "server"


def save_report(result: ScanResult, sb: LocalSandbox) -> Path:
    from .report import render_html

    d = PACTGUARD_HOME / "reports" / f"{time.strftime('%Y%m%d-%H%M%S')}-{_slug(result.server_name)}"
    d.mkdir(parents=True, exist_ok=True)
    data = result.to_dict()
    data["report_dir"] = str(d)
    (d / "report.json").write_text(json.dumps(data, indent=2, default=str))
    (d / "report.html").write_text(render_html(data))
    if sb.trace_file.exists():
        shutil.copy(sb.trace_file, d / "trace.log")
    return d
