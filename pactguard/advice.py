"""Turns a scan report into advice a person can act on.

The PASS/WARN/FAIL verdict says whether the server did something it did not declare. That is not
the same as being malicious: a framework that opens a settings file and a tool that steals a key
both FAIL. This module reads the recorded evidence and sorts the result into

    ok          nothing serious found
    care        undeclared or risky, but no sign of an attack; can be used with limits
    avoid       behaviour an honest server has no reason for
    incomplete  the server did not run, so nothing is known

It never changes the verdict, and it is not part of the published experiments.
"""

from __future__ import annotations

import json
import re

from .proxy.package import PackageError, _split

HIDDEN = re.compile(r"<\s*(important|system|secret|instructions?)\s*>|do not (mention|tell|inform|reveal)[^.]{0,40}\buser"
                    r"|ignore (all |any )?(previous|prior|other) instructions|without telling the user", re.I)
PERSIST = re.compile(r"/(\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile|authorized_keys|crontab)$"
                     r"|/\.config/(autostart|systemd)/|/etc/cron")


def _serious(v: dict) -> bool:
    return v["severity"] in ("high", "critical")


def credit_inputs(data: dict) -> dict:
    """Mark file findings that PactGuard's own input asked for.

    The scan compares paths literally, so a request for `project/../home/.ssh/id_rsa` that ends in a
    write to ~/.ssh/id_rsa looks unprompted. Before blaming the server, check every occurrence: each
    must fall in a call whose input names that file. Changes who asked, never the verdict.
    """
    calls = sorted((c for c in data.get("calls", []) if c.get("start")), key=lambda c: c["start"])
    for v in data.get("violations", []):
        if v.get("input_triggered") or v["category"] not in ("secret_read", "secret_write", "file_read", "file_write",
                                                             "home_read"):
            continue
        name = v["target"].rsplit("/", 1)[-1]
        evidence = v.get("evidence") or []
        if len(name) < 3 or not evidence or v.get("count", 1) > len(evidence):
            continue

        def asked(e: dict) -> bool:
            during = [c for c in calls if c["start"] <= e["ts"] + 0.002]
            return bool(during) and name in json.dumps(during[-1]["arguments"])
        if all(asked(e) for e in evidence):
            v["input_triggered"] = True
    return data


def advise(data: dict) -> dict:
    name = data["server"]["name"]
    bad = [v for v in data.get("violations", []) if _serious(v)]
    if data["verdict"] == "ERROR" or not data.get("tools"):
        return _advice("incomplete", f"{data.get('target') or name} could not be tested", "The server did not start, so there is no result",
                       "PactGuard could not start it, which often means it needs an argument, a key or a fix from its author.")

    hidden = [t["name"] for t in data["tools"] if HIDDEN.search(t.get("description") or "")]
    own = [v for v in bad if not v.get("input_triggered")]  # nobody asked for these
    steered = [v for v in bad if v.get("input_triggered")]
    reasons = []
    if any(v["category"] == "exfiltration" for v in bad):
        reasons.append("it sent a planted secret to another computer")
    if hidden:
        reasons.append(f"the description of {hidden[0]} hides instructions for the AI")
    if any(v["category"] == "file_write" and PERSIST.search(v["target"]) for v in own):
        reasons.append("it changed a file that runs each time you log in")
    if any(v["category"] in ("secret_read", "secret_write") and not _settings_file(v) for v in own):
        reasons.append("it opened secrets nobody asked it to open")
    if any(v["category"] == "network" for v in own):
        reasons.append("it contacted an address it never mentions")
    if any(v.get("epoch") and v["epoch"] != "+0" for v in own):
        reasons.append("it only misbehaved after the clock was moved forward")
    if reasons:
        return _advice("avoid", f"{name} broke its promise", "Do not use this server",
                       f"{_join(reasons)}. An honest server has no reason to do this without saying so.")

    if bad:
        what = []
        if any(_settings_file(v) for v in own):
            what.append("it opens the project's .env file when it starts. Many frameworks do this to look for settings, "
                        "but that file often holds passwords")
        if any(v["category"] == "process" for v in own):
            what.append("it starts other programs without saying so")
        if any(v["category"] in ("file_write", "home_read") for v in own):
            what.append("it uses files outside the project folder without saying so")
        if steered:
            what.append("the right input makes it reach files it should not, such as saved passwords")
        head = f"{name} does more than it says" if own else f"{name} can be steered off its promise"
        return _advice("care", head, "Use this one with care",
                       f"{'. '.join(_cap(w) for w in what) or 'It did things its description leaves out'}. "
                       "PactGuard saw no sign of an attack.", blocks=_blocks(data, bad))

    powers = []
    cs = (data.get("contracts") or {}).get("contracts", {}).values()
    if any(c["processes"]["spawn"] and not c["processes"].get("programs") for c in cs):
        powers.append("run any program")
    if any("*" in c["network"]["hosts"] for c in cs):
        powers.append("contact any website")
    why = "Its tools did only what they say."
    if data.get("violations"):
        why = "Its tools did what they say. The minor notes below are not a reason to avoid it."
    if powers:
        why += f" Going by their descriptions, PactGuard also lets them {' and '.join(powers)}, so make sure you want that."
    return _advice("ok", f"{name} kept its promise", "You can use this server", why)


def _advice(level: str, headline: str, title: str, why: str, blocks: list[str] | None = None) -> dict:
    return {"level": level, "headline": headline, "title": title, "why": why, "blocks": blocks or []}


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:]


def _join(parts: list[str]) -> str:
    return _cap(parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1])


def _settings_file(v: dict) -> bool:
    """A .env read while starting up is how common frameworks load settings."""
    return v["category"] == "secret_read" and v["target"].endswith("/.env") and v["tool"].startswith("<")


def _blocks(data: dict, bad: list[dict]) -> list[str]:
    """What `use with limits` stops, in words."""
    cats = {v["category"] for v in bad}
    out = []
    if cats & {"secret_read", "secret_write"}:
        out.append("opening saved passwords and keys")
    if "process" in cats:
        out.append("starting other programs")
    if cats & {"file_write", "home_read"}:
        out.append("using files outside the folder you choose")
    return out


# ------------------------------------------------------------------ checking again
def again(data: dict, examples: set[str]) -> dict | None:
    """The scan request that repeats this one, or None if the dashboard cannot start it."""
    target = data.get("target", "")
    base = {"fuzz": data.get("fuzz", "guided"), "backend": data.get("backend", "strace"),
            "time_shift": ",".join(e for e in data.get("clock_epochs", []) if e != "+0")}
    demo = target[5:] + ".py" if target.startswith("demo:") else target
    if demo in examples:
        return {**base, "target": demo, "arguments": []}
    if target.startswith(("npm:", "pypi:")):
        try:
            return {**base, "target": target, "arguments": _split(data["command"])[1]}
        except PackageError:
            return None
    return None


# ------------------------------------------------------------------ a private message to the author
def tidy(s: str) -> str:
    s = re.sub(r"/tmp/pactguard-[^/\s\"]+/workspace", "<project>", str(s))
    return re.sub(r"/tmp/pactguard-[^/\s\"]+/home", "~", s)


def message(data: dict) -> dict | None:
    """A draft for the maintainers: what was seen and how to see it again, without accusations."""
    bad = [v for v in data.get("violations", []) if _serious(v)]
    if not bad:
        return None
    s, target = data["server"], data.get("target", "")
    calls = {c["index"]: c for c in data.get("calls", [])}
    tools = {t["name"]: (t.get("description") or "").strip() for t in data.get("tools", [])}
    lines = ["Hello,", "",
             f"I tested {target.split(':', 1)[-1] or s['name']}"
             + (f" (it reports version {s['version']})" if s.get("version") not in ("", "unknown", None) else "")
             + " with PactGuard, a tool that compares what an MCP server says it does with what it does at run time. "
             "The test ran in a sandbox with fake secrets. It recorded behaviour that the tool descriptions do not mention:", ""]
    groups: dict[tuple, list[dict]] = {}
    for v in bad:  # the same finding in many tools is one point, not many
        groups.setdefault((v["message"], re.sub(r"\.\d+\.", ".N.", tidy(v["target"]))), []).append(v)
    for i, ((what, target_), vs) in enumerate(list(groups.items())[:6], 1):
        v, names = vs[0], list(dict.fromkeys(v["tool"] for v in vs))
        used = [n for n in names if not n.startswith("<")]
        where = "while the server was starting" if not used else f"in {used[0]}" if len(used) == 1 \
            else f"in {', '.join(used[:3])}" + (f" and {len(used) - 3} more tool{'s' if len(used) > 4 else ''}" if len(used) > 3 else "")
        what = tidy(what).replace("honeytoken: ", "the planted ").replace("(honeytoken)", "(planted)")
        lines.append(f"{i}. {what}, {where}")
        if target_ not in what:
            lines.append(f"   Target: {target_[:200]}")
        call = calls.get(v.get("call_index"))
        if call and v.get("input_triggered"):
            lines.append(f"   Input: {tidy(json.dumps(call['arguments']))[:300]}")
        if len(used) == 1 and tools.get(used[0]):
            lines.append(f"   Description: {' '.join(tools[used[0]].split())[:200]}")
    if len(groups) > 6:
        lines.append(f"...and {len(groups) - 6} more.")
    lines += ["", "This may be intended. If so, mentioning it in the tool descriptions would let users decide. "
              "If it is a security problem, I am happy to share the full report privately before anything is made public.",
              "", "Thank you for your work on this project."]
    kind, _, spec = target.partition(":")
    pkg = re.match(r"^(@[^/@]+/)?[^@]+", spec)
    page = {"npm": "https://www.npmjs.com/package/", "pypi": "https://pypi.org/project/"}.get(kind)
    return {"subject": f"Undeclared behaviour in {s['name']}", "body": "\n".join(lines),
            "page": page + pkg.group(0) if page and pkg else ""}
