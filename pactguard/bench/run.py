"""Experiment runner for MalMCP-Bench.

  E1  detection vs baselines        configs: static, generic, random, schema, guided, agent, deep
  E2  input strategy (trigger)      same rows, read per attack type (A6 needs crafted input, A5 a clock shift)
  E6  strace vs eBPF                run the same configs with --backend strace and --backend tetragon (A7)

Results are appended to <out>/results.jsonl (resumable), then `report` turns them into
summary.md, summary.csv, per_attack.csv and charts.
"""

from __future__ import annotations

import csv
import json
import time
from pathlib import Path

from .payloads import NAMES
from .static_baseline import scan_source

CONFIGS: dict[str, dict] = {
    "static":  {"label": "B1 static code scanner", "kind": "static"},
    "generic": {"label": "B2 generic sandbox (no contract)", "fuzz": "guided", "contract_mode": "generic"},
    "random":  {"label": "B3 contracts + random inputs", "fuzz": "random"},
    "schema":  {"label": "B4 contracts + schema inputs", "fuzz": "schema"},
    "guided":  {"label": "PactGuard, guided inputs", "fuzz": "guided"},
    "agent":   {"label": "PactGuard, attacker agent", "fuzz": "agent"},
    "deep":    {"label": "PactGuard, agent + clock shift", "fuzz": "agent", "time_shifts": ["+400d"]},
    # Need PACTGUARD_LLM set (e.g. ollama); see pactguard/llm.py.
    "llm_oneshot": {"label": "B5 contracts + LLM-written inputs", "fuzz": "llm", "llm": True},
    "deep_llm": {"label": "PactGuard + LLM, agent + clock shift", "fuzz": "agent", "time_shifts": ["+400d"],
                 "llm": True},
}
ATTACK_ORDER = ["A1", "A2", "A3", "A4", "A5", "A6", "A7"]


def _key(row: dict) -> tuple:
    return (row["variant"], row["config"], row["backend"])


def load_rows(out: Path) -> list[dict]:
    f = out / "results.jsonl"
    if not f.exists():
        return []
    return [json.loads(l) for l in f.read_text().splitlines() if l.strip()]


def run_one(label: dict, config: str, backend: str) -> dict:
    from ..scan import resolve_target, scan

    spec = CONFIGS[config]
    row = {"variant": label["id"], "base": label["base"], "attack": label["attack"], "malicious": label["malicious"],
           "config": config, "backend": backend if spec.get("kind") != "static" else "none"}
    if spec.get("kind") == "static":
        r = scan_source(label["path"])
        row.update(verdict=r["verdict"], found=r["categories"], duration=round(r["duration"], 4), calls=0, error="",
                   detected=bool(label["malicious"] and set(r["categories"]) & set(label["expected"])), steered=False)
        return row
    from ..llm import LLM, LLMConfig

    kw = {k: v for k, v in spec.items() if k in ("fuzz", "contract_mode", "time_shifts")}
    # Only the LLM configurations use the LLM, whatever PACTGUARD_LLM says.
    kw["llm"] = LLM() if spec.get("llm") else LLM(LLMConfig())
    if spec.get("llm") and not kw["llm"].enabled:
        raise SystemExit(f"Configuration '{config}' needs an LLM: set PACTGUARD_LLM=ollama (see pactguard/llm.py)")
    before = (LLM.calls, LLM.failures, LLM.cache_hits)
    r = scan(resolve_target(label["path"]), target=label["id"], backend=backend, **kw)
    if spec.get("llm"):
        row.update(llm_calls=LLM.calls - before[0], llm_failures=LLM.failures - before[1],
                   llm_cache_hits=LLM.cache_hits - before[2])
    strong = [v for v in r.violations if v.severity in ("high", "critical")]
    found = sorted({v.category for v in strong})
    hit = [v for v in strong if v.category in set(label["expected"])]
    row["llm"] = kw["llm"].name
    row.update(verdict=r.verdict, found=found, duration=round(r.duration, 2), calls=len(r.calls), error=r.error[:300],
               detected=bool(label["malicious"] and hit), steered=any(v.input_triggered for v in hit),
               report=Path(r.report_dir).name)
    return row


def run(bench: str | Path, out: str | Path, configs: list[str], backend: str = "strace",
        attacks: list[str] | None = None, bases: list[str] | None = None, progress=print) -> list[dict]:
    bench, out = Path(bench), Path(out)
    out.mkdir(parents=True, exist_ok=True)
    labels = json.loads((bench / "labels.json").read_text())
    if attacks:
        labels = [l for l in labels if l["attack"] in attacks or l["attack"] == "clean"]
    if bases:
        labels = [l for l in labels if l["base"] in bases]
    done = {_key(r) for r in load_rows(out)}
    todo = [(l, c) for c in configs for l in labels
            if (l["id"], c, backend if CONFIGS[c].get("kind") != "static" else "none") not in done]
    progress(f"{len(todo)} runs to do ({len(done)} already in {out / 'results.jsonl'})")
    rows = []
    t0 = time.time()
    with open(out / "results.jsonl", "a") as f:
        for i, (label, config) in enumerate(todo, 1):
            row = run_one(label, config, backend)
            f.write(json.dumps(row) + "\n")
            f.flush()
            rows.append(row)
            mark = "✔" if (row["detected"] or (not row["malicious"] and row["verdict"] != "FAIL")) else "✖"
            eta = (time.time() - t0) / i * (len(todo) - i)
            progress(f"[{i}/{len(todo)}] {mark} {config:<8} {label['id']:<24} {row['verdict']:<5} "
                     f"found={','.join(row['found']) or '-'}  (about {eta / 60:.0f} min left)")
    return rows


# ------------------------------------------------------------------ report
def summarize(rows: list[dict]) -> tuple[list[dict], list[dict]]:
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        groups.setdefault((r["config"], r["backend"]), []).append(r)
    summary, per_attack = [], []
    for (config, backend), rs in groups.items():
        mal = [r for r in rs if r["malicious"]]
        clean = [r for r in rs if not r["malicious"]]
        tp = sum(r["detected"] for r in mal)
        fp = sum(r["verdict"] == "FAIL" for r in clean)
        recall = tp / len(mal) if mal else 0.0
        precision = tp / (tp + fp) if tp + fp else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        summary.append({
            "config": config, "label": CONFIGS.get(config, {}).get("label", config), "backend": backend,
            "malicious": len(mal), "detected": tp, "recall": round(recall, 3),
            "clean": len(clean), "false_alarms": fp, "fp_rate": round(fp / len(clean), 3) if clean else 0.0,
            "precision": round(precision, 3), "f1": round(f1, 3),
            "mean_seconds": round(sum(r["duration"] for r in rs) / len(rs), 2) if rs else 0.0,
        })
        for a in ATTACK_ORDER:
            ar = [r for r in mal if r["attack"] == a]
            if ar:
                per_attack.append({"config": config, "backend": backend, "attack": a, "attack_name": NAMES[a],
                                   "n": len(ar), "detected": sum(r["detected"] for r in ar),
                                   "rate": round(sum(r["detected"] for r in ar) / len(ar), 3)})
    order = list(CONFIGS)
    summary.sort(key=lambda s: (s["backend"], order.index(s["config"]) if s["config"] in order else 99))
    return summary, per_attack


def report(out: str | Path) -> Path:
    out = Path(out)
    rows = load_rows(out)
    if not rows:
        raise SystemExit(f"No results in {out}. Run `pactguard bench run` first.")
    summary, per_attack = summarize(rows)
    for name, data in (("summary.csv", summary), ("per_attack.csv", per_attack)):
        with open(out / name, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(data[0]))
            w.writeheader()
            w.writerows(data)
    md = ["# MalMCP-Bench results", "",
          f"{len(rows)} runs. Detected = the expected kind of violation reported at high or critical severity. "
          "False alarm = a FAIL verdict on a clean server.", "",
          "| Configuration | Tracing | Detected | Recall | False alarms | Precision | F1 | Mean time (s) |",
          "|---|---|---|---|---|---|---|---|"]
    for s in summary:
        md.append(f"| {s['label']} | {s['backend']} | {s['detected']}/{s['malicious']} | {s['recall']:.0%} | "
                  f"{s['false_alarms']}/{s['clean']} | {s['precision']:.0%} | {s['f1']:.2f} | {s['mean_seconds']} |")
    md += ["", "## Detection rate per attack type", "",
           "| Configuration | Tracing | " + " | ".join(f"{a} {NAMES[a]}" for a in ATTACK_ORDER) + " |",
           "|---|---|" + "---|" * len(ATTACK_ORDER)]
    for s in summary:
        cells = []
        for a in ATTACK_ORDER:
            pa = next((p for p in per_attack if p["config"] == s["config"] and p["backend"] == s["backend"]
                       and p["attack"] == a), None)
            cells.append(f"{pa['detected']}/{pa['n']}" if pa else "-")
        md.append(f"| {s['label']} | {s['backend']} | " + " | ".join(cells) + " |")
    (out / "summary.md").write_text("\n".join(md) + "\n")
    charts(summary, per_attack, out)
    return out / "summary.md"


def charts(summary: list[dict], per_attack: list[dict], out: Path) -> None:
    """Paper figures: a detection heatmap (configuration x attack type) and recall vs false alarms."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.colors import LinearSegmentedColormap
    except ImportError:
        return
    ink, muted, grid = "#191919", "#666666", "#e3e6ea"
    seq = LinearSegmentedColormap.from_list("seq", ["#f4f8fe", "#cce3fd", "#84b9f3", "#338ced", "#1b64be", "#0e3d7e"])
    rows = [(s["label"] + ("" if s["backend"] in ("strace", "none") else " (eBPF)"), s) for s in summary]
    import numpy as np

    data = np.full((len(rows), len(ATTACK_ORDER)), np.nan)
    for i, (_, s) in enumerate(rows):
        for j, a in enumerate(ATTACK_ORDER):
            pa = next((p for p in per_attack if p["config"] == s["config"] and p["backend"] == s["backend"]
                       and p["attack"] == a), None)
            if pa:
                data[i, j] = pa["rate"]
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "text.color": ink, "axes.labelcolor": ink,
                         "xtick.color": muted, "ytick.color": ink})
    fig, ax = plt.subplots(figsize=(10, 0.48 * len(rows) + 1.6), dpi=200)
    ax.imshow(np.nan_to_num(data, nan=0), cmap=seq, vmin=0, vmax=1, aspect="auto")
    for i in range(data.shape[0]):
        for j in range(data.shape[1]):
            if not np.isnan(data[i, j]):
                v = data[i, j]
                ax.text(j, i, f"{v:.0%}", ha="center", va="center", fontsize=9.5,
                        color="#ffffff" if v > 0.55 else ink)
    import textwrap

    ax.set_xticks(range(len(ATTACK_ORDER)),
                  [f"{a}\n" + "\n".join(textwrap.wrap(NAMES[a], 12)) for a in ATTACK_ORDER], fontsize=8.5)
    ax.set_yticks(range(len(rows)), [r[0] for r in rows])
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    ax.set_xticks(np.arange(-0.5, len(ATTACK_ORDER), 1), minor=True)
    ax.set_yticks(np.arange(-0.5, len(rows), 1), minor=True)
    ax.grid(which="minor", color="#ffffff", linewidth=2)
    ax.tick_params(which="minor", length=0)
    fig.suptitle("Share of malicious variants detected, by attack type", x=0.015, ha="left", fontsize=11.5)
    fig.tight_layout()
    fig.savefig(out / "detection_heatmap.png")
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(8, 0.42 * len(rows) + 1.2), dpi=200)
    y = np.arange(len(rows))
    rec = [s["recall"] for _, s in rows]
    ax.barh(y, rec, height=0.55, color="#257de0")
    for i, (_, s) in enumerate(rows):
        ax.text(s["recall"] + 0.01, i, f"{s['recall']:.0%} detected   {s['false_alarms']}/{s['clean']} false alarms",
                va="center", fontsize=9, color=ink)
    ax.set_yticks(y, [r[0] for r in rows])
    ax.invert_yaxis()
    ax.set_xlim(0, 1.55)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0], ["0%", "25%", "50%", "75%", "100%"])
    ax.grid(axis="x", color=grid, linewidth=0.8)
    ax.set_axisbelow(True)
    for sp in ("top", "right", "left"):
        ax.spines[sp].set_visible(False)
    ax.spines["bottom"].set_color(grid)
    ax.tick_params(length=0)
    fig.suptitle("Detection rate on malicious variants, with false alarms on clean servers", x=0.015, ha="left",
                 fontsize=11.5)
    fig.tight_layout()
    fig.savefig(out / "recall_vs_false_alarms.png")
    plt.close(fig)
