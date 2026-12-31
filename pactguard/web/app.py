"""`pactguard dashboard`: a local web console over scans, approvals and live enforcement events.

Binds to 127.0.0.1 by default. The "run a scan" endpoint only accepts the bundled demo
servers or npm:/pypi: package names, never arbitrary commands.
"""

from __future__ import annotations

import asyncio
import json
import re
import threading
import time
import uuid
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .. import advice, config, connect as connect_mod, store
from ..sandbox import tetragon

STATIC = Path(__file__).parent / "static"
EXAMPLES = config.examples_dir()
REPORT_ID = re.compile(r"^[A-Za-z0-9_.-]+$")
PACKAGE = re.compile(r"^(npm|pypi):@?[A-Za-z0-9_.][@A-Za-z0-9_./-]*$")
ARGUMENT = re.compile(r"^[A-Za-z0-9_@%+=:,./{}-]{1,300}$")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]", "testserver"}

app = FastAPI(title="PactGuard", docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.middleware("http")
async def only_this_computer(request: Request, call_next):
    """The dashboard can change AI app settings, so other websites open in the browser must not
    be able to reach it (DNS rebinding, cross-site requests)."""
    name = request.headers.get("host", "").rsplit(":", 1)[0] if not request.headers.get("host", "").endswith("]") \
        else request.headers["host"]
    if name not in LOCAL_HOSTS:
        return JSONResponse({"detail": "open the dashboard at http://localhost"}, 403)
    origin = request.headers.get("origin")
    if request.method != "GET" and origin and origin.split("://", 1)[-1] != request.headers.get("host"):
        return JSONResponse({"detail": "request came from another website"}, 403)
    return await call_next(request)


JOBS: dict[str, dict] = {}
_jobs_lock = threading.Lock()


# ------------------------------------------------------------------ helpers
def _report_summary(d: Path) -> dict | None:
    try:
        data = json.loads((d / "report.json").read_text())
    except (OSError, json.JSONDecodeError):
        return None
    sev: dict[str, int] = {}
    for v in data.get("violations", []):
        sev[v["severity"]] = sev.get(v["severity"], 0) + 1
    return {
        "trace": _trace(data),
        "advice": advice.advise(advice.credit_inputs(data))["level"],
        "id": d.name,
        "server": data["server"]["name"] if data.get("tools") else data.get("target") or data["server"]["name"],
        "version": data["server"]["version"],
        "verdict": data["verdict"],
        "started": data["started"],
        "duration_s": data.get("duration_s"),
        "fuzz": data.get("fuzz"),
        "backend": data.get("backend", "strace"),
        "epochs": data.get("clock_epochs", ["+0"]),
        "tools": len(data.get("tools", [])),
        "calls": len(data.get("calls", [])),
        "violations": len(data.get("violations", [])),
        "severity": sev,
        "target": data.get("target", ""),
    }


def _trace(data: dict) -> dict:
    """When each call ran and when each undeclared action happened, as fractions of the test (0 to 1)."""
    calls = [c for c in data.get("calls", []) if c.get("start")]
    spikes = [(e["ts"], v["severity"], i) for i, v in enumerate(data.get("violations", []))
              for e in v.get("evidence", []) if e.get("ts")]
    times = [c["start"] for c in calls] + [c.get("end") or c["start"] for c in calls] + [t for t, _, _ in spikes]
    if not times:
        return {"calls": [], "spikes": []}
    t0, span = min(times), max(max(times) - min(times), 1e-6)
    return {"calls": [round((c["start"] - t0) / span, 4) for c in calls],
            "spikes": [{"x": round((t - t0) / span, 4), "severity": sev, "violation": i} for t, sev, i in spikes]}


def _reports() -> list[dict]:
    out = []
    for d in sorted(config.reports_dir().iterdir(), reverse=True):
        if d.is_dir():
            s = _report_summary(d)
            if s:
                out.append(s)
    return out


def _example_info(p: Path) -> dict:
    text = p.read_text(errors="replace")
    doc = re.search(r'^"""(.*?)"""', text, re.S)
    doc = doc.group(1).strip() if doc else ""
    first = doc.splitlines()[0] if doc else p.stem
    kind = re.match(r"^([A-Za-z-]+) demo server", first)
    title = first.split(":", 1)[1] if ":" in first else first
    claims = re.search(r'Claims:\s*"?(.*?)"?\n', doc)
    expected = re.search(r"Expected[^:]*:\s*(.*?)(?:\n\n|\Z)", doc, re.S)
    return {
        "file": p.name,
        "kind": kind.group(1).lower() if kind else "demo",
        "title": title.strip().rstrip("."),
        "claims": claims.group(1).strip() if claims else "",
        "expected": " ".join(expected.group(1).replace("`", "").split()) if expected else "",
    }


# ------------------------------------------------------------------ pages
@app.get("/", response_class=HTMLResponse)
def index():
    return FileResponse(STATIC / "index.html")


# ------------------------------------------------------------------ read API
@app.get("/api/overview")
def overview():
    reports = _reports()
    latest: dict[str, dict] = {}
    for r in reports:  # newest first: keep the latest scan per server
        latest.setdefault(r["server"], r)
    approvals = store.list_approvals()
    connected = connect_mod.connections()
    events = store.recent_events(200)
    return {
        "servers": list(latest.values()),
        "approved": [{"name": a.name, "server": a.server_name, "version": a.version, "tools": len(a.tool_hashes),
                      "approved_at": a.approved_at, "target": a.target, "report": Path(a.report_dir).name, "limited": a.limited,
                      "apps": connected.get(a.name, [])} for a in approvals],
        "counts": {
            "scans": len(reports),
            "failing": sum(1 for r in latest.values() if r["verdict"] == "FAIL"),
            "servers": len(latest),
            "blocked": sum(1 for e in events if e["action"] in ("blocked", "quarantine")),
        },
        "events": events[:8],
    }


@app.get("/api/reports")
def reports(limit: int = 100):
    return _reports()[:limit]


@app.get("/api/reports/{rid}")
def report(rid: str):
    if not REPORT_ID.match(rid):
        raise HTTPException(400, "bad report id")
    p = config.reports_dir() / rid / "report.json"
    if not p.exists():
        raise HTTPException(404, "report not found")
    data = json.loads(p.read_text())
    data["id"] = rid
    data["trace"] = _trace(data)
    advice.credit_inputs(data)
    data["advice"] = advice.advise(data)
    data["message"] = advice.message(data)
    data["again"] = advice.again(data, {p.name for p in EXAMPLES.glob("*.py")})
    return data


@app.get("/api/events")
def events(limit: int = 100, server: str | None = None):
    return store.recent_events(limit, server)


@app.get("/api/events/stream")
async def event_stream():
    async def gen():
        last = (store.recent_events(1) or [{"id": 0}])[0]["id"]
        while True:
            new = store.recent_events(50, since_id=last)
            for e in reversed(new):
                last = max(last, e["id"])
                yield f"data: {json.dumps(e, default=str)}\n\n"
            yield ": keep-alive\n\n"
            await asyncio.sleep(1)

    return StreamingResponse(gen(), media_type="text/event-stream")


@app.get("/api/examples")
def examples():
    if not EXAMPLES.exists():
        return []
    return [_example_info(p) for p in sorted(EXAMPLES.glob("*.py"))]


# ------------------------------------------------------------------ actions
class ScanRequest(BaseModel):
    target: str
    fuzz: str = "guided"
    backend: str = "strace"
    time_shift: str = ""
    arguments: list[str] = []
    refresh: bool = False  # look for a newer version of the package


@app.post("/api/scans")
def start_scan(req: ScanRequest):
    if req.fuzz not in ("guided", "agent", "schema", "random", "llm"):
        raise HTTPException(400, "unknown fuzzing strategy")
    if req.backend not in ("strace", "tetragon"):
        raise HTTPException(400, "unknown backend")
    if req.time_shift and not re.match(r"^\+\d+[smhdy]?(,\+\d+[smhdy]?)*$", req.time_shift):
        raise HTTPException(400, "time shift must look like +30d or +30d,+400d")
    if len(req.arguments) > 20 or not all(ARGUMENT.match(a) for a in req.arguments):
        raise HTTPException(400, "arguments may only contain letters, digits and _@%+=:,./{}-")
    if PACKAGE.match(req.target):
        target = req.target
    else:
        p = (EXAMPLES / req.target).resolve()
        if p.parent != EXAMPLES.resolve() or not p.exists() or p.suffix != ".py":
            raise HTTPException(400, "pick a bundled demo server or an npm:/pypi: package")
        target = str(p)

    job = uuid.uuid4().hex[:12]
    with _jobs_lock:
        JOBS[job] = {"id": job, "status": "running", "target": req.target, "started": time.time(),
                     "report": None, "error": ""}

    def work():
        from ..scan import resolve_target, scan

        try:
            shifts = [s for s in req.time_shift.split(",") if s] or None
            r = scan(resolve_target(target, req.arguments), target=req.target, fuzz=req.fuzz, backend=req.backend,
                     time_shifts=shifts, refresh=req.refresh)
            with _jobs_lock:
                JOBS[job].update(status="done", report=Path(r.report_dir).name, verdict=r.verdict, error=r.error)
        except Exception as e:  # noqa: BLE001
            with _jobs_lock:
                JOBS[job].update(status="failed", error=f"{type(e).__name__}: {e}")

    threading.Thread(target=work, daemon=True).start()
    return JOBS[job]


@app.get("/api/scans/{job}")
def scan_status(job: str):
    with _jobs_lock:
        if job not in JOBS:
            raise HTTPException(404, "no such scan")
        return JOBS[job]


class ApproveRequest(BaseModel):
    report: str
    name: str | None = None
    limited: bool = False


@app.post("/api/approve")
def approve(req: ApproveRequest):
    data = report(req.report)
    limited = req.limited and data["verdict"] == "FAIL" and data["advice"]["level"] == "care"
    if data["verdict"] in ("FAIL", "ERROR") and not limited:
        raise HTTPException(400, f"cannot approve a server whose scan verdict is {data['verdict']}")
    data["report_dir"] = str(config.reports_dir() / req.report)
    a = store.approval_from_report(data, req.name)
    a.limited = limited
    before = store.load_approval(a.name)
    store.save_approval(a)
    if limited:
        from ..proxy.trial import starts
        problem = starts(a.name)
        if problem:
            store.save_approval(before) if before else store.delete_approval(a.name)
            raise HTTPException(400, f"It does not work with these limits: {problem}. Look for another server.")
    store.log_event(a.name, "", "approved", f"version {a.version}, {len(a.tool_hashes)} tools pinned"
                    + (", with limits" if limited else ""))
    return {"name": a.name, "version": a.version, "tools": len(a.tool_hashes)}


# ------------------------------------------------------------------ AI apps
class ConnectRequest(BaseModel):
    name: str
    client: str
    workspace: str | None = None


@app.get("/api/apps")
def apps():
    return {"apps": connect_mod.CLIENTS, "workspace": str(config.default_workspace()), "mac": connect_mod.on_mac(), "ebpf": tetragon.available()[0]}


@app.post("/api/connect")
def connect_app(req: ConnectRequest):
    try:
        msg = connect_mod.connect(req.name, req.client, req.workspace)
    except connect_mod.ConnectError as e:
        raise HTTPException(400, str(e)) from e
    return {"message": msg, "command": msg if req.client == "claude-code" else ""}


@app.post("/api/disconnect")
def disconnect_app(req: ConnectRequest):
    try:
        return {"message": connect_mod.disconnect(req.name, req.client)}
    except connect_mod.ConnectError as e:
        raise HTTPException(400, str(e)) from e


def _replace_old_dashboard() -> None:
    """A dashboard whose terminal was closed may still hold the port; stop it."""
    import os
    import signal

    pid_file = config.home() / "dashboard.pid"
    try:
        pid = int(pid_file.read_text())
        cmd = Path(f"/proc/{pid}/cmdline").read_bytes()
        if pid != os.getpid() and b"pactguard" in cmd and b"dashboard" in cmd:
            os.kill(pid, signal.SIGTERM)
            time.sleep(1)
    except (OSError, ValueError):
        pass
    pid_file.write_text(str(os.getpid()))


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    import uvicorn

    _replace_old_dashboard()
    uvicorn.run(app, host=host, port=port, log_level="warning", timeout_graceful_shutdown=1)
