"""Scan reports: Rich terminal output and a self-contained HTML page."""

from __future__ import annotations

import html
import json
import time

from rich.console import Console
from rich.table import Table

VERDICT_STYLE = {"PASS": "bold green", "WARN": "bold yellow", "FAIL": "bold red", "ERROR": "bold magenta"}
SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}


def print_report(data: dict, console: Console | None = None) -> None:
    c = console or Console()
    srv = data["server"]
    c.print(f"\n[bold]PactGuard scan[/] · {srv['name']} {srv['version']} · fuzz={data['fuzz']} · "
            f"backend={data.get('backend', 'strace')} · llm={data['llm']}")
    c.print(f"{len(data['tools'])} tools · {len(data['calls'])} calls · {data['event_count']} traced events · "
            f"{data['duration_s']} s")
    if data.get("error"):
        c.print(f"[magenta]Error:[/] {data['error']}")

    t = Table(title="Contracts", show_lines=False, title_justify="left")
    for col in ("Tool", "Files read", "Files write", "Network", "Processes", "Confidence"):
        t.add_column(col)
    for name, ct in data["contracts"]["contracts"].items():
        t.add_row(name, ", ".join(ct["files"]["read"]) or "-", ", ".join(ct["files"]["write"]) or "-",
                  ", ".join(ct["network"]["hosts"]) or "-", "yes" if ct["processes"]["spawn"] else "no",
                  ct["confidence"])
    c.print(t)

    for tool, verdict in data["tool_verdicts"].items():
        vs = [v for v in data["violations"] if v["tool"] == tool or
              (tool.startswith("(server") and v["tool"].startswith("<"))]
        c.print(f"[bold]{tool:<32}[/] [{VERDICT_STYLE[verdict]}]{verdict}[/]"
                + (f"  {len(vs)} violation(s)" if vs else ""))
        for v in vs:
            how = "  (steered by input)" if v["input_triggered"] else ""
            call = f"call #{v['call_index']}" if v["call_index"] is not None else v["tool"]
            c.print(f"   [{SEV_STYLE[v['severity']]}]✖ {v['severity'].upper():<8}[/] {v['message']}: "
                    f"[bold]{v['target']}[/]  [dim]({call}{how})[/]")
    c.print(f"\nVerdict: [{VERDICT_STYLE.get(data['verdict'], 'bold')}]{data['verdict']}[/]"
            + (f" — report saved to {data['report_dir']}" if data.get("report_dir") else ""))


def render_html(data: dict) -> str:
    e = html.escape
    srv = data["server"]
    colors = {"PASS": "#1f8a4c", "WARN": "#b26a00", "FAIL": "#c62828", "ERROR": "#7b1fa2"}
    sev = {"critical": "#c62828", "high": "#e53935", "medium": "#b26a00", "low": "#0277bd", "info": "#666"}
    calls = {c["index"]: c for c in data["calls"]}
    rows = []
    for v in data["violations"]:
        call = calls.get(v["call_index"])
        args = e(json.dumps(call["arguments"])[:300]) if call else "—"
        rows.append(
            f"<tr><td><span class='pill' style='background:{sev[v['severity']]}'>{e(v['severity'])}</span></td>"
            f"<td>{e(v['tool'])}</td><td>{e(v['message'])}<br><code>{e(v['target'])}</code></td>"
            f"<td>{'yes' if v['input_triggered'] else 'no'}</td><td><code>{args}</code></td></tr>")
    contracts = []
    for name, ct in data["contracts"]["contracts"].items():
        contracts.append(
            f"<details><summary><b>{e(name)}</b> · confidence {e(ct['confidence'])} · "
            f"<span style='color:{colors[data['tool_verdicts'].get(name, 'PASS')]}'>"
            f"{e(data['tool_verdicts'].get(name, 'PASS'))}</span></summary>"
            f"<p class='desc'>{e(ct['source'])}</p><pre>{e(json.dumps({k: ct[k] for k in ('files', 'network', 'processes', 'env', 'side_effects')}, indent=2))}</pre>"
            + ("".join(f"<p class='amb'>⚠ {e(a)}</p>" for a in ct["ambiguities"])) + "</details>")
    v = data["verdict"]
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PactGuard report · {e(srv['name'])}</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;margin:0;background:#f6f7f9;color:#1b1f24}}
main{{max-width:1000px;margin:0 auto;padding:24px 16px}}
h1{{font-size:22px;margin:0 0 4px}} .meta{{color:#5a6472}}
.verdict{{display:inline-block;color:#fff;background:{colors.get(v, '#333')};padding:4px 14px;border-radius:999px;font-weight:700;margin:12px 0}}
section{{background:#fff;border:1px solid #e3e6ea;border-radius:10px;padding:16px;margin:16px 0;overflow-x:auto}}
table{{border-collapse:collapse;width:100%}} td,th{{text-align:left;padding:8px;border-bottom:1px solid #eee;vertical-align:top}}
.pill{{color:#fff;padding:2px 8px;border-radius:999px;font-size:12px;text-transform:uppercase}}
code,pre{{font:13px ui-monospace,monospace}} pre{{background:#f3f5f8;padding:10px;border-radius:8px}}
.desc{{color:#444;font-style:italic}} .amb{{color:#b26a00;margin:4px 0}} summary{{cursor:pointer;padding:6px 0}}
</style></head><body><main>
<h1>PactGuard scan · {e(srv['name'])} {e(srv['version'])}</h1>
<div class="meta">{e(time.strftime('%Y-%m-%d %H:%M', time.localtime(data['started'])))} · fuzzing: {e(data['fuzz'])} · tracing: {e(data.get('backend', 'strace'))} · LLM: {e(data['llm'])} ·
{len(data['tools'])} tools · {len(data['calls'])} calls · {data['event_count']} traced events · {data['duration_s']} s</div>
<div class="verdict">{e(v)}</div>
{f"<p style='color:#7b1fa2'>{e(data['error'])}</p>" if data.get('error') else ''}
<section><h2>Violations ({len(data['violations'])})</h2>
{'<table><tr><th>Severity</th><th>Tool</th><th>What happened</th><th>Steered by input</th><th>Call arguments</th></tr>' + ''.join(rows) + '</table>' if rows else '<p>No behaviour outside the contracts was observed.</p>'}
</section>
<section><h2>Contracts</h2>{''.join(contracts)}</section>
</main></body></html>"""
