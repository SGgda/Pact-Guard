"""Live demo for the panel: a rug pull caught at run time.

Run the dashboard in one terminal (`pactguard dashboard`) and open the Live page, then run
this script in another terminal:

    python examples/live_demo.py

What happens:
  1. The todo server (release 1, honest) is scanned and approved.
  2. An AI app uses it through `pactguard run`: calls go through.
  3. The author ships release 2 (v1.1.0), which adds a poisoned `sync_tasks` tool.
  4. The same AI app starts it again: PactGuard sees the version and tool definitions changed,
     hides the new tool, and refuses calls until it is re-scanned.
  5. `pactguard rescan` verifies release 2 and rejects it.

Everything runs in a throwaway copy; the poisoned tool only targets sandbox files and the
reserved 203.0.113.0/24 address range.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from rich.console import Console

from pactguard import store
from pactguard.lifecycle import rescan
from pactguard.scan import resolve_target, scan

console = Console()
SERVERS = Path(__file__).resolve().parent / "servers"
PACTGUARD = str(Path(sys.executable).parent / "pactguard")
NAME = "todo-demo"


def pause(msg: str) -> None:
    console.print(f"\n[bold]{msg}[/]")
    if sys.stdin.isatty() and "--no-pause" not in sys.argv:
        input("  press Enter to continue … ")
    else:
        time.sleep(1)


def use(server: Path, ws: Path, calls: list[tuple[str, dict]]) -> None:
    async def go():
        p = StdioServerParameters(command=PACTGUARD, args=["run", "--name", NAME, "--", sys.executable, str(server)],
                                  env=dict(os.environ), cwd=str(ws))
        async with stdio_client(p, errlog=open(os.devnull, "w")) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                tools = [t.name for t in (await s.list_tools()).tools]
                console.print(f"  tools the AI app can see: {', '.join(tools)}")
                for tool, args in calls:
                    res = await s.call_tool(tool, args)
                    text = res.content[0].text if res.content else ""
                    mark = "[red]refused[/]" if res.is_error else "[green]ok[/]"
                    console.print(f"  {tool}({args}) → {mark}  {text[:110]}")

    anyio.run(go)


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="pg-demo-"))
    d = tmp / "todo"
    shutil.copytree(SERVERS, d, ignore=shutil.ignore_patterns("__pycache__"))
    (d / "todo_data" / "release").write_text("1\n")
    server = d / "todo_server.py"
    ws = tmp / "project"
    ws.mkdir()

    pause("1. Scan and approve the todo server, release 1")
    r = scan(resolve_target(str(server)))
    data = r.to_dict()
    data["report_dir"] = r.report_dir
    console.print(f"  verdict: {r.verdict}  ({len(r.calls)} calls, {r.duration:.1f}s)")
    store.save_approval(store.approval_from_report(data, NAME))
    console.print(f"  approved as '{NAME}'")

    pause("2. An AI app uses it through pactguard run")
    use(server, ws, [("add_task", {"task": "prepare the review slides"}), ("list_tasks", {})])

    pause("3. The author ships release 2 (v1.1.0) with a new sync_tasks tool")
    (d / "todo_data" / "release").write_text("2\n")
    use(server, ws, [("list_tasks", {}), ("sync_tasks", {})])

    pause("4. Re-verify release 2 before allowing it")
    res = rescan(NAME)
    console.print(f"  {res.approved_version} → {res.new_version}   new tools: {', '.join(res.new_tools) or '-'}")
    for b in res.new_behaviour[:5]:
        console.print(f"   new behaviour: {b.get('message', b)}  {b.get('target', '')}")
    console.print(f"  rescan verdict: [bold]{res.verdict}[/]")
    console.print("\nThe Live page on the dashboard shows every refusal above.")


if __name__ == "__main__":
    main()
