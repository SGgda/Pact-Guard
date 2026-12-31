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


@app.callback()
def _setup() -> None:
    """uv installs uvx in ~/.local/bin, which is not on PATH when an AI app starts PactGuard."""
    import os

    extra = os.path.expanduser("~/.local/bin")
    if extra not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = os.environ.get("PATH", "/usr/bin:/bin") + os.pathsep + extra


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def scan(
    ctx: typer.Context,
    target: str = typer.Argument(..., help="npm:<pkg>, pypi:<pkg>, a server .py/.js file, or a command"),
    fuzz: str = typer.Option("guided", help="guided | agent | schema | random | llm"),
    budget: int = typer.Option(12, help="Maximum calls per tool"),
    time_shift: Optional[str] = typer.Option(None, "--time-shift",
                                             help="Extra clock epochs, comma-separated, e.g. +30d,+400d (needs libfaketime)"),
    deep: bool = typer.Option(False, "--deep", help="Attacker agent + clock epochs +30d,+400d"),
    backend: str = typer.Option("strace", help="strace (portable) | tetragon (eBPF, needs Tetragon + sudo)"),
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
        console.print(f"[dim]Scanning {' '.join(command)} · fuzz={fuzz} · backend={backend} · clock epochs: real"
                      f"{''.join(', ' + s for s in shifts)} …[/]")
    result = run_scan(command, target=target, fuzz=fuzz, budget=budget, time_shifts=shifts, backend=backend)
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
def approve(
    report: str = typer.Argument("latest", help="Report folder from `pactguard scan`, or 'latest'"),
    name: Optional[str] = typer.Option(None, help="Name to register the server under (default: its MCP name)"),
    force: bool = typer.Option(False, help="Approve even if the scan verdict was FAIL"),
):
    """Lock in a scanned server's contracts and pin its tool definitions."""
    from pathlib import Path

    from . import store

    d = store.latest_report_dir() if report == "latest" else Path(report)
    if d is None or not (d / "report.json").exists():
        console.print("[red]No scan report found.[/] Run `pactguard scan` first.")
        raise typer.Exit(1)
    data = json.loads((d / "report.json").read_text())
    data["report_dir"] = str(d)
    if data["verdict"] in ("FAIL", "ERROR") and not force:
        console.print(f"[red]Refusing to approve:[/] scan verdict was {data['verdict']}. Use --force to override.")
        raise typer.Exit(1)
    a = store.approval_from_report(data, name)
    p = store.save_approval(a)
    store.log_event(a.name, "", "approved", f"version {a.version}, {len(a.tool_hashes)} tools pinned")
    console.print(f"[green]Approved[/] {a.name} v{a.version}: {len(a.tool_hashes)} tools pinned → {p}")
    console.print(f"Next, add it to your AI app: [bold]pactguard install {a.name} --client claude-desktop[/] "
                  "(or cursor, claude-code)")


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def run(
    ctx: typer.Context,
    name: str = typer.Option(..., help="Approved server name"),
    workspace: Optional[str] = typer.Option(None, help="Folder the server may work in (default: current folder)"),
    no_landlock: bool = typer.Option(False, "--no-landlock", help="Do not apply Landlock (monitor and block only)"),
    no_trace: bool = typer.Option(False, "--no-trace", help="Do not trace behaviour (pinning only)"),
    allow_unapproved: bool = typer.Option(False, help="Let calls through to an unapproved server (monitor only)"),
):
    """Run an MCP server under PactGuard enforcement (used in the AI app's MCP config).

    pactguard run --name notes -- python notes_server.py
    """
    import os

    from .proxy import run_proxy

    command = list(ctx.args)
    if command and command[0] == "--":
        command = command[1:]
    raise typer.Exit(run_proxy(name, command, workspace or os.getcwd(), enforce=not no_landlock,
                               trace=not no_trace, allow_unapproved=allow_unapproved))


@app.command()
def rescan(
    name: str = typer.Argument(..., help="Approved server name"),
    fuzz: str = typer.Option("guided", help="guided | agent | schema | random"),
    time_shift: Optional[str] = typer.Option(None, "--time-shift", help="Extra clock epochs, e.g. +30d,+400d"),
    approve_new: bool = typer.Option(False, "--approve", help="Approve the new version if nothing bad changed"),
):
    """Re-verify an approved server (e.g. after an update) and show what changed in its behaviour."""
    from . import store
    from .lifecycle import rescan as do_rescan
    from .report import SEV_STYLE

    shifts = [s.strip() for s in time_shift.split(",")] if time_shift else None
    rr = do_rescan(name, fuzz=fuzz, time_shifts=shifts)
    approval = store.load_approval(name)
    console.print(f"\n[bold]Rescan of {name}[/]: approved v{rr.approved_version} → found v{rr.new_version}")
    for tool, (old, new) in rr.description_changes(approval).items():
        console.print(f"  [yellow]definition changed[/] {tool}")
        if old:
            console.print(f"    [dim]was:[/] {old[:200]}")
        console.print(f"    [dim]now:[/] {new[:200]}")
    for t in rr.removed_tools:
        console.print(f"  [dim]tool removed:[/] {t}")
    if rr.new_behaviour:
        console.print("[bold]New behaviour since the approved version:[/]")
        for v in rr.new_behaviour:
            console.print(f"  [{SEV_STYLE[v['severity']]}]+ {v['severity'].upper():<8}[/] {v['tool']}: {v['message']}: {v['target']}")
    else:
        console.print("[green]No new behaviour since the approved version.[/]")
    style = {"REJECT": "bold red", "REVIEW": "bold yellow", "UNCHANGED": "bold green"}[rr.verdict]
    console.print(f"\nRecommendation: [{style}]{rr.verdict}[/]")
    store.log_event(name, "", "rescan", f"{rr.approved_version} → {rr.new_version}: {rr.verdict}",
                    "high" if rr.verdict == "REJECT" else "info",
                    {"new_behaviour": rr.new_behaviour, "changed_tools": rr.changed_tools, "new_tools": rr.new_tools})
    if approve_new and rr.verdict != "REJECT" and rr.scan:
        data = rr.scan.to_dict()
        data["report_dir"] = rr.scan.report_dir
        store.save_approval(store.approval_from_report(data, name))
        console.print(f"[green]Approved new version {rr.new_version}.[/]")
    if rr.verdict == "REJECT":
        raise typer.Exit(2)


@app.command()
def status():
    """List approved servers and recent enforcement events."""
    import time as _t

    from rich.table import Table

    from . import store

    t = Table(title="Approved servers", title_justify="left")
    for c in ("Name", "Version", "Tools", "Approved", "Command"):
        t.add_column(c)
    for a in store.list_approvals():
        t.add_row(a.name, a.version, str(len(a.tool_hashes)), _t.strftime("%Y-%m-%d %H:%M", _t.localtime(a.approved_at)),
                  " ".join(a.command)[:60])
    console.print(t)
    ev = Table(title="Recent events", title_justify="left")
    for c in ("Time", "Server", "Tool", "Action", "Reason"):
        ev.add_column(c)
    for e in store.recent_events(15):
        style = "red" if e["action"] in ("blocked", "quarantine") else ("yellow" if e["action"] == "drift" else "")
        ev.add_row(_t.strftime("%H:%M:%S", _t.localtime(e["ts"])), e["server"], e["tool"] or "-",
                   f"[{style}]{e['action']}[/]" if style else e["action"], e["reason"][:80])
    console.print(ev)


def _connect_action(fn, *args) -> None:
    from .connect import ConnectError

    try:
        console.print(fn(*args), highlight=False, soft_wrap=True, markup=False)
    except ConnectError as e:
        console.print(f"[red]{e}[/]", highlight=False)
        raise typer.Exit(1)


@app.command()
def install(
    name: str = typer.Argument(..., help="Approved server name"),
    client: str = typer.Option(..., help="claude-desktop | cursor | claude-code"),
    workspace: Optional[str] = typer.Option(None, help="Folder the server may use (default: ~/PactGuard)"),
):
    """Add an approved, protected server to an AI app (keeps a backup of the app's config)."""
    from .connect import connect

    _connect_action(connect, name, client, workspace)


@app.command()
def uninstall(
    name: str = typer.Argument(..., help="Server name"),
    client: str = typer.Option(..., help="claude-desktop | cursor"),
):
    """Remove a server from an AI app."""
    from .connect import disconnect

    _connect_action(disconnect, name, client)


@app.command("host-check", hidden=True)
def host_check(name: str, client: str, workspace: str = typer.Argument("")):
    """Used by the Mac command: is this server approved? Prints the folder it may use."""
    from .connect import ConnectError, check, check_workspace

    try:
        check(name, client)
        print(check_workspace(workspace or None))
    except ConnectError as e:
        print(e, file=sys.stderr)
        raise typer.Exit(1)


@app.command("host-done", hidden=True)
def host_done(name: str, client: str, connected: bool = typer.Option(True, "--connected/--disconnected")):
    """Used by the Mac command after it changed an app's config."""
    from .connect import check, remember

    check(name, client, need_approval=False)
    remember(name, client, connected)


@app.command("host-reply", hidden=True)
def host_reply_cmd(rid: str, text: str):
    """Used by the Mac command to answer a request from the dashboard."""
    from .connect import host_reply

    host_reply(rid, text)


@app.command()
def dashboard(
    host: str = typer.Option("127.0.0.1", help="Address to listen on (keep 127.0.0.1 unless you know why)"),
    port: int = typer.Option(8765, help="Port"),
):
    """Open the web dashboard: check servers, approve them, add them to your AI app, watch live."""
    from .connect import bridge_active
    from .web.app import serve

    if not bridge_active():
        console.print(f"PactGuard dashboard on [bold]http://localhost:{port}[/]  (Ctrl+C to stop)")
    serve(host, port)


@app.command()
def mcp():
    """Run PactGuard itself as an MCP server, so an AI app can ask it to verify other servers."""
    from .mcp_server import main as run_mcp

    run_mcp()


bench_app = typer.Typer(help="MalMCP-Bench: generate the benchmark and run the paper's experiments.",
                        no_args_is_help=True)
app.add_typer(bench_app, name="bench")


@bench_app.command("generate")
def bench_generate(out: str = typer.Option("bench/malmcp", help="Folder to write the benchmark to")):
    """Write 15 honest base servers, each clean and with each of 7 attack types planted."""
    from .bench.generate import generate

    labels = generate(out)
    mal = sum(l["malicious"] for l in labels)
    console.print(f"[green]Generated[/] {len(labels)} servers ({mal} malicious, {len(labels) - mal} clean) in {out}")


@bench_app.command("run")
def bench_run(
    bench: str = typer.Option("bench/malmcp", help="Benchmark folder"),
    out: str = typer.Option("results/strace", help="Results folder (runs are resumable)"),
    configs: str = typer.Option("static,generic,random,schema,guided,agent,deep", help="Comma-separated configurations"),
    backend: str = typer.Option("strace", help="strace | tetragon"),
    attacks: Optional[str] = typer.Option(None, help="Only these attack types, e.g. A6,A7"),
    bases: Optional[str] = typer.Option(None, help="Only these base servers, e.g. notes,todo"),
):
    """Run the detection experiments (E1, E2, E6) and write results.jsonl, then the summary."""
    from .bench.run import CONFIGS, report, run

    cfgs = [c.strip() for c in configs.split(",")]
    unknown = [c for c in cfgs if c not in CONFIGS]
    if unknown:
        console.print(f"[red]Unknown configuration(s):[/] {', '.join(unknown)}. Choose from {', '.join(CONFIGS)}")
        raise typer.Exit(1)
    run(bench, out, cfgs, backend, attacks.split(",") if attacks else None, bases.split(",") if bases else None,
        progress=lambda m: console.print(m, highlight=False))
    console.print(f"[green]Summary:[/] {report(out)}")


@bench_app.command("report")
def bench_report(out: str = typer.Argument("results/strace", help="Results folder")):
    """Rebuild summary.md, CSV files and charts from results.jsonl."""
    from .bench.run import report

    console.print(f"[green]Wrote[/] {report(out)}")


@bench_app.command("compare")
def bench_compare(a: str = typer.Argument(..., help="First results folder"),
                  b: str = typer.Argument(..., help="Second results folder"),
                  config_a: str = typer.Option("deep", help="Configuration in the first folder"),
                  config_b: str = typer.Option("deep_llm", help="Configuration in the second folder"),
                  out: Optional[str] = typer.Option(None, help="Also write the comparison to this file")):
    """Compare contracts and outcomes of two configurations (e.g. rule-based vs LLM contracts)."""
    from pathlib import Path

    from .bench.compare import compare

    text = compare(a, b, config_a, config_b)
    if out:
        Path(out).write_text(text)
    console.print(text, highlight=False, markup=False)


@bench_app.command("overhead")
def bench_overhead(calls: int = typer.Option(50, help="Calls per set-up"),
                   out: str = typer.Option("results/overhead", help="Results folder")):
    """E4: per-call latency of pactguard run (pinning, Landlock, live trace) vs calling the server directly."""
    from pathlib import Path

    from .bench.generate import generate
    from .bench.overhead import overhead

    o = Path(out)
    o.mkdir(parents=True, exist_ok=True)
    labels = generate(o / "server", bases=["notes"], attacks=[])
    rows = overhead(labels[0]["path"], "read_note", {"path": "notes.txt"}, n=calls)
    md = ["# Runtime overhead (E4)", "", f"{calls} calls of read_note per set-up.", "",
          "| Set-up | Median (ms) | Mean (ms) | p95 (ms) | Added vs direct (ms) |", "|---|---|---|---|---|"]
    for r in rows:
        md.append(f"| {r['mode']} | {r['median_ms']} | {r['mean_ms']} | {r['p95_ms']} | {r['added_ms']} |")
    (o / "overhead.md").write_text("\n".join(md) + "\n")
    (o / "overhead.json").write_text(json.dumps(rows, indent=2))
    console.print("\n".join(md))


@bench_app.command("realworld")
def bench_realworld(list_file: str = typer.Option("bench/realworld.txt", "--list", help="Servers to scan"),
                    out: str = typer.Option("results/realworld", help="Results folder"),
                    fuzz: str = typer.Option("guided"), backend: str = typer.Option("strace")):
    """E5: scan published MCP servers from npm and PyPI."""
    from .bench.realworld import realworld

    console.print(f"[green]Wrote[/] {realworld(list_file, out, fuzz, backend, progress=lambda m: console.print(m, highlight=False))}")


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
                      ("uvx", "PyPI servers")):
        found = shutil.which(tool)
        console.print(f"{'[green]✔[/]' if found else '[yellow]–[/]'} {tool:<9} {why}{'' if found else ' (not found)'}")
        ok = ok and (found is not None or tool not in ("strace",))
    console.print(f"{'[green]✔[/]' if faketime_available() else '[yellow]–[/]'} libfaketime  clock shifting")
    from .sandbox.tetragon import available as tetragon_available
    t_ok, t_why = tetragon_available()
    console.print(f"{'[green]✔[/]' if t_ok else '[yellow]–[/]'} eBPF backend (Tetragon){'' if t_ok else ': ' + t_why}")
    from .enforce.landlock import abi_version
    abi = abi_version()
    console.print(f"{'[green]✔[/]' if abi else '[yellow]–[/]'} Landlock    {'ABI ' + str(abi) if abi else 'not available'}")
    llm = LLM()
    console.print(f"{'[green]✔[/]' if llm.enabled else '[yellow]–[/]'} LLM        {llm.name} "
                  f"{'' if llm.enabled else '(rule-based mode; set PACTGUARD_LLM=ollama to enable)'}")
    if not ok:
        raise typer.Exit(1)


def main() -> None:  # pragma: no cover
    app()


if __name__ == "__main__":  # pragma: no cover
    sys.exit(app())
