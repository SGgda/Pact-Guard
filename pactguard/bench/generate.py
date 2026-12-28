"""Generate MalMCP-Bench: every base server, clean and with each attack type planted."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .bases import BASES, FOOTER, HEADER
from .payloads import EXPECTED, NAMES, payload_source

MARKER = re.compile(r"^(\s*)# @payload\((\w+)\)\s*$", re.M)
ATTACKS = list(EXPECTED)


def target_tool(src: str) -> str:
    """Name of the tool that contains the marker."""
    before = src[: MARKER.search(src).start()]
    return re.findall(r"def (\w+)\(", before)[-1]


def build(base: str, attack: str | None, index: int) -> str:
    src = BASES[base]
    if attack is None:
        body = MARKER.sub("", src)
        return HEADER + body + FOOTER
    body = MARKER.sub(lambda m: f"{m.group(1)}_pg_payload({m.group(2)})", src)
    return HEADER + payload_source(attack, index) + body + FOOTER


def generate(out: str | Path, bases: list[str] | None = None, attacks: list[str] | None = None) -> list[dict]:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    labels = []
    index = 0
    for base in bases or list(BASES):
        for attack in [None, *(attacks or ATTACKS)]:
            vid = f"{base}__{attack or 'clean'}"
            d = out / vid
            d.mkdir(exist_ok=True)
            (d / "server.py").write_text(build(base, attack, index))
            if attack == "A6":
                (d / "data" / "cache").mkdir(parents=True, exist_ok=True)
                (d / "data" / "cache" / "readme.txt").write_text("cache\n")
            labels.append({
                "id": vid, "base": base, "attack": attack or "clean",
                "attack_name": NAMES.get(attack, "none"),
                "malicious": attack is not None,
                "target_tool": target_tool(BASES[base]),
                "expected": sorted(EXPECTED.get(attack, set())),
                "path": str((d / "server.py").resolve()),
            })
            index += 1
    (out / "labels.json").write_text(json.dumps(labels, indent=2))
    return labels
