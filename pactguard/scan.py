"""`pactguard scan`: extract contracts, exercise every tool in the traced sandbox, diff."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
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
    epochs: list[str] = field(default_factory=lambda: ["+0"])
    backend: str = "strace"

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "command": self.command,
            "server": {"name": self.server_name, "version": self.server_version},
            "fuzz": self.fuzz,
            "llm": self.llm,
            "clock_epochs": self.epochs,
            "backend": self.backend,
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


def generic_contracts(server: str, version: str, tools: list[str]) -> ContractSet:
    """Baseline B2: the same rules for every tool, ignoring its description (a generic sandbox policy):
    the workspace is fully usable, nothing else is."""
    from .contract.schema import Contract, FileRules

    cs = ContractSet(server=server, version=version)
    for t in tools:
        cs.contracts[t] = Contract(server=server, version=version, tool=t, extractor="generic",
                                   files=FileRules(read=["$WORKSPACE/**"], write=["$WORKSPACE/**"]))
    return cs


def resolve_target(target: str, extra: list[str] | None = None) -> list[str]:
    """npm:<pkg>  pypi:<pkg>  demo:<name>  a .py/.js file  or a full command."""
    extra = extra or []
    from .config import examples_dir
    if target.startswith("demo:"):
        name = target[5:]
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name) or not (examples_dir() / f"{name}.py").exists():
            raise SystemExit(f"No demo server called {name!r}.")
        target = str(examples_dir() / f"{name}.py")
    if target.endswith(".py") and Path(target).resolve().parent == examples_dir().resolve():
        return [sys.executable, str(Path(target).resolve()), *extra]  # demos need our own mcp package
    if target.startswith("npm:"):
        return ["npx", "-y", target[4:], *extra]
    if target.startswith("pypi:"):
        return ["uvx", target[5:], *extra]
    if target.endswith(".py") and Path(target).exists():
        return [shutil.which("python3") or "python3", str(Path(target).resolve()), *extra]
    if target.endswith((".js", ".mjs")) and Path(target).exists():
        return ["node", str(Path(target).resolve()), *extra]
    return [target, *extra]


def _pkg_cache() -> Path:
    from .config import home
    d = home() / "pkgcache"
    d.mkdir(parents=True, exist_ok=True)
    return d


def launcher_env() -> dict[str, str]:
    """npx/uvx settings that point both at PactGuard's own package cache."""
    cache = _pkg_cache()
    return {
        "npm_config_cache": str(cache / "npm"),
        "npm_config_prefer_offline": "true",
        "npm_config_fund": "false",
        "npm_config_audit": "false",
        "UV_CACHE_DIR": str(cache / "uv"),
        "UV_TOOL_DIR": str(cache / "uv-tools"),
        "UV_PYTHON_INSTALL_DIR": str(cache / "uv-python"),
    }


def warm_package(command: list[str], env: dict[str, str], cwd: str, timeout: float = 600,
                 refresh: bool = False) -> str:
    """Download the package an npx/uvx command needs. refresh: look for a newer version."""
    pkg = next((a for a in command[1:] if not a.startswith("-")), None)
    if not pkg:
        return ""
    if os.path.basename(command[0]) == "npx":
        warm = ["npm", "exec", "--yes", f"--package={pkg}", "--", "node", "-e", "0"]
        if refresh:
            env = {**env, "npm_config_prefer_offline": "false", "npm_config_prefer_online": "true"}
    else:
        warm = ["uvx", *(["--refresh"] if refresh else []), "--from", pkg, "python", "-c", "0"]
    try:
        r = subprocess.run(warm, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
    except Exception as e:  # noqa: BLE001
        return f"could not download {pkg}: {e}"
    if r.returncode != 0:
        return f"could not download {pkg}: {(r.stderr or r.stdout).strip()[-400:]}"
    return ""


def prepare_launcher(sb: LocalSandbox, command: list[str], timeout: float = 600, refresh: bool = False) -> str:
    """Download an npx/uvx package *before* tracing, into a cache shared across scans.

    Without this, the traced run would include the launcher fetching the package from the
    npm registry or PyPI, which is not the server's own behaviour. The traced run then uses
    the cache without going online. Returns an error message, or "" on success.
    """
    launcher = os.path.basename(command[0]) if command else ""
    if launcher not in ("npx", "uvx"):
        return ""
    sb.extra_env.update(launcher_env())
    passthrough = {k: v for k, v in os.environ.items()  # proxies and CA bundles, if the machine needs them
                   if k.upper() in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE",
                                    "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "UV_NATIVE_TLS")}
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sb.home), "LANG": "C.UTF-8",
           **passthrough, **sb.extra_env}
    err = warm_package(command, env, str(sb.workspace), timeout, refresh)
    if err:
        return err
    if launcher == "uvx":
        sb.extra_env["UV_OFFLINE"] = "1"
    return ""


def _server_paths(command: list[str]) -> list[str]:
    paths = []
    for a in command:
        p = Path(a)
        if p.is_absolute() and p.exists():
            paths.append(str(p.parent if p.is_file() else p))
    return paths


async def _run_epoch(sb: LocalSandbox, command: list[str], shift: str, trace_file: Path, *, fuzz: str,
                     budget: int, llm: LLM, cs: ContractSet | None, call_timeout: float,
                     backend: str = "strace", contract_mode: str = "description"):
    """Start the server once (with the clock shifted by `shift`) and exercise every tool.

    Returns (name, version, tools, contracts, calls, error, events)."""
    tracer = None
    if backend == "tetragon":
        from .sandbox.tetragon import TetragonTracer
        tracer = TetragonTracer(sb.root)
        tracer.start_stream()
    exe, args, env = sb.wrap(command, trace_file=trace_file, faketime=shift, tracer=tracer)
    source = tracer.snapshot if tracer else None
    tools: list[ToolInfo] = []
    calls: list[CallRecord] = []
    name, version, error = command[0], "unknown", ""
    stderr = sb.root / f"server-stderr{trace_file.stem.removeprefix('trace')}.log"
    try:
        with anyio.fail_after(900):
            async with open_session(exe, args, env, str(sb.workspace), str(stderr),
                                    on_spawn=tracer.arm if tracer else None) as s:
                name, version = s.server_name, s.server_version
                tools = await s.list_tools()
                if cs is None and contract_mode == "generic":
                    cs = generic_contracts(name, version, [t.name for t in tools])
                if cs is None:
                    cs = extract_contracts(name, version, [t.to_dict() for t in tools], llm)
                if fuzz == "agent":
                    from .fuzz.agent import run_agent
                    await run_agent(s, tools, cs, sb, llm, budget=budget, call_timeout=call_timeout,
                                    trace_file=trace_file, source=source)
                elif fuzz == "llm":
                    from .fuzz.agent import run_llm_oneshot
                    await run_llm_oneshot(s, tools, cs, sb, llm, budget=budget, call_timeout=call_timeout)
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
        if stderr.exists():
            tail = stderr.read_text(errors="replace")[-800:]
            if tail.strip():
                error += f"\nserver stderr:\n{tail}"
    for c in calls:
        c.epoch = shift
    if tracer:
        events = await anyio.to_thread.run_sync(tracer.stop)
    else:
        await anyio.sleep(0.2)
        events = parse_strace(trace_file)
    return name, version, tools, cs, calls, error, events


async def scan_async(command: list[str], *, target: str | None = None, fuzz: str = "guided", budget: int = 12,
                     faketime: str | None = None, time_shifts: list[str] | None = None, llm: LLM | None = None,
                     contracts: ContractSet | None = None, call_timeout: float = 10.0,
                     keep_sandbox: bool = False, backend: str = "strace",
                     contract_mode: str = "description", setup: list[list[str]] | None = None,
                     refresh: bool = False) -> ScanResult:
    """Scan once per clock epoch: real time first, then each shift (e.g. ["+30d", "+400d"]).

    backend: "strace" (portable, no root) or "tetragon" (eBPF, needs Tetragon + passwordless sudo)."""
    llm = llm or LLM()
    if backend == "tetragon":
        from .sandbox.tetragon import available
        ok, why = available()
        if not ok:
            raise RuntimeError(f"Tetragon backend unavailable: {why}")
    sb = LocalSandbox.create(backend=backend)
    template = list(command)  # saved in the report, so `pactguard run` can fill in the real folder
    command = [c.replace("{WORKSPACE}", str(sb.workspace)) for c in command]
    for step in setup or []:
        subprocess.run(step, cwd=str(sb.workspace), capture_output=True, timeout=60)
    prep_error = prepare_launcher(sb, command, refresh=refresh)
    started = time.time()
    epochs = ["+0"] + [s for s in (time_shifts or ([faketime] if faketime else [])) if s and s != "+0"]
    tools: list[ToolInfo] = []
    all_calls: list[CallRecord] = []
    violations: list[Violation] = []
    errors: list[str] = [prep_error] if prep_error else []
    name, version, cs = target or command[0], "unknown", contracts
    event_count = 0
    for i, shift in enumerate(epochs):
        trace_file = sb.root / f"trace-{i}.log"
        n, v, t, cs, calls, error, events = await _run_epoch(sb, command, shift, trace_file, fuzz=fuzz,
                                                             budget=budget, llm=llm, cs=cs,
                                                             call_timeout=call_timeout, backend=backend,
                                                             contract_mode=contract_mode)
        if i == 0:
            name, version, tools = n, v, t
        if error:
            errors.append(f"[clock {shift}] {error}" if len(epochs) > 1 else error)
        offset = len(all_calls)
        for c in calls:
            c.index += offset
        all_calls += calls
        event_count += len(events)
        ctx = DiffContext(cs or ContractSet(server=name, version=version), calls, sb.honeytokens,
                          str(sb.workspace), str(sb.home), str(sb.root), server_paths=_server_paths(command) + [str(_pkg_cache())])
        found = diff(events, ctx)
        for viol in found:
            viol.epoch = shift if shift != "+0" else ""
            if viol.epoch:
                viol.message += f" (clock {shift})"
        violations += found
    from .diff.engine import SEVERITY_ORDER
    violations.sort(key=lambda v: (-SEVERITY_ORDER[v.severity], v.tool, v.target))
    calls = all_calls
    error = "\n".join(errors)
    cs = cs or ContractSet(server=name, version=version)
    sb.trace_file = sb.root / "trace-0.log"
    tool_verdicts = {t.name: verdict_for([v for v in violations if v.tool == t.name]) for t in tools}
    other = [v for v in violations if v.tool not in tool_verdicts]
    if other:
        tool_verdicts["(server, outside tool calls)"] = verdict_for(other)
    verdict = verdict_for(violations) if not error or calls else "ERROR"
    result = ScanResult(target or " ".join(template), template, name, version, fuzz, llm.name, started,
                        time.time() - started, tools, cs, calls, violations, event_count,
                        tool_verdicts, verdict, error)
    result.epochs = epochs
    result.backend = backend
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

    from . import config
    d = config.reports_dir() / f"{time.strftime('%Y%m%d-%H%M%S')}-{_slug(result.server_name)}"
    d.mkdir(parents=True, exist_ok=True)
    data = result.to_dict()
    data["report_dir"] = str(d)
    (d / "report.json").write_text(json.dumps(data, indent=2, default=str))
    (d / "report.html").write_text(render_html(data))
    for tf in [*sorted(sb.root.glob("trace-*.log")), *sorted(sb.root.glob("*.events.json"))]:
        shutil.copy(tf, d / tf.name)
    return d
