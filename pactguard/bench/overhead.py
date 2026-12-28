"""E4: runtime overhead of `pactguard run` per tool call, and scan time per backend.

Calls one cheap tool N times in four set-ups and reports per-call latency:
  direct            the AI app talks to the server itself
  pinning           pactguard run --no-landlock --no-trace (definition pinning only)
  landlock          pactguard run --no-trace (pinning + Landlock)
  full              pactguard run (pinning + Landlock + live trace check)
"""

from __future__ import annotations

import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from .. import store
from ..scan import resolve_target, scan

MODES = {"direct": None, "pinning": ["--no-landlock", "--no-trace"], "landlock": ["--no-trace"], "full": []}


async def _measure(command: str, args: list[str], cwd: str, n: int, tool: str, arguments: dict) -> list[float]:
    p = StdioServerParameters(command=command, args=args, cwd=cwd, env=dict(os.environ))
    out = []
    async with stdio_client(p, errlog=open(os.devnull, "w")) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            await s.list_tools()
            await s.call_tool(tool, arguments)  # warm-up
            for _ in range(n):
                t = time.perf_counter()
                res = await s.call_tool(tool, arguments)
                out.append((time.perf_counter() - t) * 1000)
                if res.is_error:
                    raise RuntimeError(res.content[0].text if res.content else "tool error")
    return out


def overhead(server: str, tool: str, arguments: dict, n: int = 50, name: str = "bench-overhead") -> list[dict]:
    server = str(Path(server).resolve())
    r = scan(resolve_target(server))
    data = r.to_dict()
    data["report_dir"] = r.report_dir
    store.save_approval(store.approval_from_report(data, name))
    ws = tempfile.mkdtemp(prefix="pg-overhead-")
    Path(ws, "notes.txt").write_text("hello\n")
    pg = str(Path(sys.executable).parent / "pactguard")
    rows = []
    for mode, flags in MODES.items():
        if flags is None:
            cmd, args = sys.executable, [server]
        else:
            cmd, args = pg, ["run", "--name", name, *flags, "--", sys.executable, server]
        ms = anyio.run(lambda: _measure(cmd, args, ws, n, tool, arguments))
        ms.sort()
        rows.append({"mode": mode, "calls": n, "mean_ms": round(statistics.mean(ms), 2),
                     "median_ms": round(statistics.median(ms), 2), "p95_ms": round(ms[int(0.95 * (n - 1))], 2)})
    base = rows[0]["median_ms"]
    for row in rows:
        row["added_ms"] = round(row["median_ms"] - base, 2)
    return rows
