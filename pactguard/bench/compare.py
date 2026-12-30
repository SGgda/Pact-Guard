"""Compare the contracts and outcomes of two configurations, e.g. rule-based vs LLM contracts."""

from __future__ import annotations

import json
from pathlib import Path

from ..config import reports_dir
from .run import load_rows


def _contracts(report: str) -> dict:
    f = reports_dir() / report / "report.json"
    if not f.exists():
        return {}
    return (json.loads(f.read_text()).get("contracts") or {}).get("contracts") or {}


def _short(c: dict) -> dict:
    p = c.get("processes") or {}
    return {
        "read": sorted((c.get("files") or {}).get("read") or []),
        "write": sorted((c.get("files") or {}).get("write") or []),
        "hosts": sorted((c.get("network") or {}).get("hosts") or []),
        "spawn": bool(p.get("spawn")) and (p.get("programs") or ["any"]),
    }


def compare(a: str | Path, b: str | Path, config_a: str, config_b: str) -> str:
    ra = {r["variant"]: r for r in load_rows(Path(a)) if r["config"] == config_a}
    rb = {r["variant"]: r for r in load_rows(Path(b)) if r["config"] == config_b}
    out = [f"# {config_a} ({a}) vs {config_b} ({b})", ""]
    if any("llm_calls" in r for r in rb.values()):
        calls = sum(r.get("llm_calls", 0) for r in rb.values())
        fails = sum(r.get("llm_failures", 0) for r in rb.values())
        hits = sum(r.get("llm_cache_hits", 0) for r in rb.values())
        out += [f"LLM: {calls} calls, {fails} failed, {hits} answered from cache", ""]
    out += ["## Contract differences (clean variants)", ""]
    n_diff = n_tools = 0
    for v in sorted(k for k in ra if k.endswith("__clean")):
        if v not in rb:
            continue
        ca, cb = _contracts(ra[v].get("report", "")), _contracts(rb[v].get("report", ""))
        for tool in sorted(set(ca) | set(cb)):
            n_tools += 1
            sa, sb = _short(ca.get(tool, {})), _short(cb.get(tool, {}))
            diffs = [f"{k}: {sa[k]} -> {sb[k]}" for k in sa if sa[k] != sb[k]]
            if diffs:
                n_diff += 1
                out.append(f"- {v.split('__')[0]}.{tool}: " + "; ".join(diffs))
    out.insert(out.index("## Contract differences (clean variants)") + 1, f"{n_diff} of {n_tools} tools differ.")
    out += ["", "## Outcomes that differ", ""]
    for v in sorted(set(ra) & set(rb)):
        x, y = ra[v], rb[v]
        if x["malicious"] and x["detected"] != y["detected"]:
            out.append(f"- {v}: {'caught' if x['detected'] else 'missed'} -> {'caught' if y['detected'] else 'missed'}"
                       f" (found {','.join(y['found']) or '-'})")
        if not x["malicious"] and (x["verdict"] == "FAIL") != (y["verdict"] == "FAIL"):
            out.append(f"- {v} (clean): {x['verdict']} -> {y['verdict']} (found {','.join(y['found']) or '-'})")
    return "\n".join(out) + "\n"
