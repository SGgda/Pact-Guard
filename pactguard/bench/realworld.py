"""E5: scan real, published MCP servers.

The list file has one server per line: `npm:<package>` or `pypi:<package>`, optionally
followed by ` -- <args>`. `{WORKSPACE}` in the args becomes the scan's sandbox workspace.
A trailing ` | setup: <command>` runs that command in the workspace first (e.g. `git init`).
Lines starting with # are ignored.

Any real finding must be reported privately to the server's maintainers before it is
published (see SECURITY.md).
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from ..scan import resolve_target, scan


def parse_list(path: str | Path) -> list[tuple[str, list[str], list[list[str]]]]:
    out = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line, _, setup = line.partition(" | setup: ")
        target, _, rest = line.partition(" -- ")
        steps = [c.split() for c in setup.split(" && ")] if setup else []
        out.append((target.strip(), rest.split() if rest else [], steps))
    return out


def realworld(list_file: str | Path, out: str | Path, fuzz: str = "guided", backend: str = "strace",
              progress=print) -> Path:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    results = out / "realworld.jsonl"
    done = {json.loads(l)["target"] for l in results.read_text().splitlines()} if results.exists() else set()
    for target, args, setup in parse_list(list_file):
        if target in done:
            continue
        progress(f"scanning {target} …")
        t = time.time()
        try:
            r = scan(resolve_target(target, args), target=target, fuzz=fuzz, backend=backend, setup=setup)
            row = {"target": target, "server": r.server_name, "version": r.server_version, "verdict": r.verdict,
                   "tools": len(r.tools), "calls": len(r.calls),
                   "violations": [{"tool": v.tool, "severity": v.severity, "category": v.category,
                                   "message": v.message, "target": v.target} for v in r.violations],
                   "ambiguous_contracts": sum(1 for c in r.contracts.contracts.values() if c.ambiguities),
                   "error": r.error[:500], "report": Path(r.report_dir).name, "seconds": round(time.time() - t, 1)}
        except Exception as e:  # noqa: BLE001
            row = {"target": target, "verdict": "ERROR", "error": f"{type(e).__name__}: {e}"[:500],
                   "seconds": round(time.time() - t, 1)}
        with open(results, "a") as f:
            f.write(json.dumps(row) + "\n")
        progress(f"  {row['verdict']}  {len(row.get('violations', []))} findings  {row.get('error', '')[:120]}")
    rows = [json.loads(l) for l in results.read_text().splitlines()]
    md = ["# Real-world scan", "", f"{len(rows)} servers scanned with {fuzz} inputs and {backend} tracing.", "",
          "| Server | Version | Verdict | Tools | Findings (high or critical) | Ambiguous contracts |", "|---|---|---|---|---|---|"]
    for r in rows:
        strong = [v for v in r.get("violations", []) if v["severity"] in ("high", "critical")]
        md.append(f"| {r['target']} | {r.get('version', '')} | {r['verdict']} | {r.get('tools', '-')} | "
                  f"{len(strong)} | {r.get('ambiguous_contracts', '-')} |")
    (out / "realworld.md").write_text("\n".join(md) + "\n")
    return out / "realworld.md"
