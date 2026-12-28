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

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .. import config, store

STATIC = Path(__file__).parent / "static"
EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "servers"
REPORT_ID = re.compile(r"^[A-Za-z0-9_.-]+$")
PACKAGE = re.compile(r"^(npm|pypi):[@A-Za-z0-9_./-]+$")

app = FastAPI(title="PactGuard", docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=STATIC), name="static")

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
        "id": d.name,
        "server": data["server"]["name"],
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
    events = store.recent_events(200)
    return {
        "servers": list(latest.values()),
        "approved": [{"name": a.name, "server": a.server_name, "version": a.version, "tools": len(a.tool_hashes),
                      "approved_at": a.approved_at, "target": a.target} for a in approvals],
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


@app.post("/api/scans")
def start_scan(req: ScanRequest):
    if req.fuzz not in ("guided", "agent", "schema", "random", "llm"):
        raise HTTPException(400, "unknown fuzzing strategy")
    if req.backend not in ("strace", "tetragon"):
        raise HTTPException(400, "unknown backend")
    if req.time_shift and not re.match(r"^\+\d+[smhdy]?(,\+\d+[smhdy]?)*$", req.time_shift):
        raise HTTPException(400, "time shift must look like +30d or +30d,+400d")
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
            r = scan(resolve_target(target), target=req.target, fuzz=req.fuzz, backend=req.backend,
                     time_shifts=shifts)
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


@app.post("/api/approve")
def approve(req: ApproveRequest):
    data = report(req.report)
    if data["verdict"] in ("FAIL", "ERROR"):
        raise HTTPException(400, f"cannot approve a server whose scan verdict is {data['verdict']}")
    data["report_dir"] = str(config.reports_dir() / req.report)
    a = store.approval_from_report(data, req.name)
    store.save_approval(a)
    store.log_event(a.name, "", "approved", f"version {a.version}, {len(a.tool_hashes)} tools pinned")
    return {"name": a.name, "version": a.version, "tools": len(a.tool_hashes)}


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    import uvicorn

    uvicorn.run(app, host=host, port=port, log_level="warning")
