"""`pactguard mcp`: PactGuard as an MCP server.

Add it to an AI app (e.g. `claude mcp add pactguard -- pactguard mcp`) and ask things like
"Is @someone/pdf-mcp-server safe to install?" — the AI calls verify_server, reads the
verdict and the evidence, and explains it.

Scans run real server code inside PactGuard's sandbox, so verify_server only accepts
npm:/pypi: package names or files in the bundled examples folder.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from . import __version__, config, store

app = MCPServer("pactguard", version=__version__)
EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "servers"
PACKAGE = re.compile(r"^(npm|pypi):[@A-Za-z0-9_./-]+$")


def _summary(data: dict, report_id: str) -> dict:
    return {
        "report_id": report_id,
        "server": f"{data['server']['name']} {data['server']['version']}",
        "verdict": data["verdict"],
        "tool_verdicts": data["tool_verdicts"],
        "how_tested": {"inputs": data["fuzz"], "tracing": data.get("backend", "strace"),
                       "clock": data.get("clock_epochs", ["+0"]), "calls": len(data["calls"])},
        "violations": [
            {"tool": v["tool"], "severity": v["severity"], "what": v["message"], "target": v["target"],
             "steered_by_input": v["input_triggered"]}
            for v in data["violations"]
        ],
        "contracts": {n: {"files_read": c["files"]["read"], "files_write": c["files"]["write"],
                          "network": c["network"]["hosts"], "start_programs": c["processes"]["spawn"]}
                      for n, c in data["contracts"]["contracts"].items()},
        "error": data.get("error", ""),
    }


@app.tool()
async def verify_server(target: str, inputs: str = "guided", tracing: str = "strace",
                        clock_shift: str = "") -> dict:
    """Verify an MCP server before installing it: PactGuard writes a contract from each tool's
    description, runs the server in a sandbox with fake secrets, and reports every action the
    contract does not allow.

    target: "npm:<package>", "pypi:<package>", or the file name of a bundled demo server.
    inputs: "guided" (default), "agent" (attacker agent), "schema" or "random".
    tracing: "strace" (default) or "tetragon" (eBPF).
    clock_shift: optional, e.g. "+400d" to also run with the clock moved forward.
    """
    from .scan import resolve_target, scan_async

    if PACKAGE.match(target):
        resolved = target
    else:
        p = (EXAMPLES / target).resolve()
        if p.parent != EXAMPLES.resolve() or not p.exists():
            return {"error": "target must be npm:<package>, pypi:<package>, or a bundled demo server file name",
                    "demo_servers": sorted(x.name for x in EXAMPLES.glob("*.py"))}
        resolved = str(p)
    shifts = [s for s in clock_shift.split(",") if s.strip()] or None
    r = await scan_async(resolve_target(resolved), target=target, fuzz=inputs, backend=tracing, time_shifts=shifts)
    data = r.to_dict()
    return _summary(data, Path(r.report_dir).name)


@app.tool()
def list_reports(limit: int = 10) -> list[dict]:
    """List recent PactGuard scan reports, newest first."""
    out = []
    for d in sorted(config.reports_dir().iterdir(), reverse=True)[:limit]:
        try:
            data = json.loads((d / "report.json").read_text())
        except (OSError, json.JSONDecodeError):
            continue
        out.append({"report_id": d.name, "server": data["server"]["name"], "verdict": data["verdict"],
                    "violations": len(data["violations"])})
    return out


@app.tool()
def get_report(report_id: str) -> dict:
    """Get the full findings of one scan report (from list_reports or verify_server)."""
    if not re.match(r"^[A-Za-z0-9_.-]+$", report_id):
        return {"error": "bad report id"}
    p = config.reports_dir() / report_id / "report.json"
    if not p.exists():
        return {"error": "report not found"}
    return _summary(json.loads(p.read_text()), report_id)


@app.tool()
def enforcement_events(limit: int = 20) -> list[dict]:
    """Recent runtime decisions by `pactguard run`: allowed, blocked and stopped tool calls."""
    return [{k: e[k] for k in ("ts", "server", "tool", "action", "severity", "reason")}
            for e in store.recent_events(limit)]


def main() -> None:
    app.run()


if __name__ == "__main__":
    main()
