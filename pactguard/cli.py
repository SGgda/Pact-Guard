"""PactGuard command line."""

from __future__ import annotations

import json
import sys
from typing import Optional

import typer
from rich.console import Console

from . import __version__

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="PactGuard: verify MCP servers against their own tool descriptions, and enforce them.")
console = Console()


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def scan(
    ctx: typer.Context,
    target: str = typer.Argument(..., help="npm:<pkg>, pypi:<pkg>, a server .py/.js file, or a command"),
    fuzz: str = typer.Option("guided", help="guided | agent | schema | random | llm"),
    budget: int = typer.Option(12, help="Maximum calls per tool"),
    time_shift: Optional[str] = typer.Option(None, "--time-shift",
                                             help="Extra clock epochs, comma-separated, e.g. +30d,+400d (needs libfaketime)"),
    deep: bool = typer.Option(False, "--deep", help="Attacker agent + clock epochs +30d,+400d"),
    as_json: bool = typer.Option(False, "--json", help="Print the report as JSON"),
    fail_on: str = typer.Option("none", help="Exit non-zero on: fail | warn | none"),
):
    """Extract contracts, exercise every tool in a traced sandbox, and report violations.

    Extra arguments after the target are passed to the server, e.g.
    pactguard scan server.py -- --port 0
    """
    from .scan import resolve_target, scan as run_scan
    from .report import print_report

    command = resolve_target(target, list(ctx.args))
    shifts = [s.strip() for s in time_shift.split(",")] if time_shift else []
    if deep:
        fuzz = "agent" if fuzz == "guided" else fuzz
        shifts = shifts or ["+30d", "+400d"]
        budget = max(budget, 16)
    if not as_json:
        console.print(f"[dim]Scanning {' '.join(command)} · fuzz={fuzz} · clock epochs: real"
                      f"{''.join(', ' + s for s in shifts)} …[/]")
    result = run_scan(command, target=target, fuzz=fuzz, budget=budget, time_shifts=shifts)
    data = result.to_dict()
    data["report_dir"] = result.report_dir
    if as_json:
        print(json.dumps(data, indent=2, default=str))
    else:
        print_report(data, console)
    if (fail_on == "fail" and result.verdict in ("FAIL", "ERROR")) or \
       (fail_on == "warn" and result.verdict in ("WARN", "FAIL", "ERROR")):
        raise typer.Exit(2)


@app.command()
def version():
    """Show the PactGuard version."""
    console.print(f"pactguard {__version__}")


@app.command()
def doctor():
    """Check that this machine can run PactGuard scans."""
    import shutil

    from .llm import LLM
    from .sandbox import faketime_available

    ok = True
    for tool, why in (("strace", "portable tracing backend"), ("node", "npm servers"), ("npx", "npm servers"),
                      ("uvx", "PyPI servers"), ("docker", "Docker sandbox backend"), ("tetragon", "eBPF tracing")):
        found = shutil.which(tool)
        console.print(f"{'[green]✔[/]' if found else '[yellow]–[/]'} {tool:<9} {why}{'' if found else ' (not found)'}")
        ok = ok and (found is not None or tool not in ("strace",))
    console.print(f"{'[green]✔[/]' if faketime_available() else '[yellow]–[/]'} libfaketime  clock shifting")
    llm = LLM()
    console.print(f"{'[green]✔[/]' if llm.enabled else '[yellow]–[/]'} LLM        {llm.name} "
                  f"{'' if llm.enabled else '(rule-based mode; set PACTGUARD_LLM=ollama to enable)'}")
    if not ok:
        raise typer.Exit(1)


def main() -> None:  # pragma: no cover
    app()


if __name__ == "__main__":  # pragma: no cover
    sys.exit(app())
