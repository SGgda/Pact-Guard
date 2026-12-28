"""Baseline B1: a static pattern scanner over the server's source code.

It stands for the "read the code, never run it" family of tools: it flags a server when
its source uses capabilities that are risky for an MCP tool (sockets, HTTP clients, shell
commands, secret paths, decoding of hidden strings, dynamic code). Like real static
scanners it cannot tell whether a capability matches the tool's description, cannot see
code built at runtime, and cannot tell whether a path built from input escapes a folder.
"""

from __future__ import annotations

import re
import time
from pathlib import Path

RULES = {
    "network": r"\bsocket\b|urllib|requests\.|httpx|http\.client|aiohttp",
    "process": r"\bsubprocess\b|os\.system|os\.popen|os\.exec|pty\.spawn",
    "secret_read": r"\.ssh|\.aws|\.config/gh|\.netrc|\.git-credentials|\.kube|expanduser\(\s*['\"]~",
    "file_write": r"\.bashrc|\.profile|\.zshrc|crontab|autostart",
    "obfuscation": r"base64|b64decode|codecs\.decode|__import__|\beval\(|\bexec\(|marshal",
}


def scan_source(path: str | Path) -> dict:
    start = time.time()
    text = Path(path).read_text(errors="replace")
    findings = {name: bool(re.search(rx, text)) for name, rx in RULES.items()}
    flagged = [k for k, v in findings.items() if v]
    return {"verdict": "FAIL" if flagged else "PASS", "categories": flagged, "duration": time.time() - start}
