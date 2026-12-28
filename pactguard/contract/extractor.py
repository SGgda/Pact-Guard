"""C1: turn a tool's description and input schema into a capability contract.

Two extractors:
  * RuleExtractor - keyword and pattern rules. Always available, deterministic, free.
  * LLM extraction - asks the configured LLM (see pactguard.llm) for a contract; its answer
    is validated and merged with the rule result. If the LLM is off or fails, rules win.

Design rule: when in doubt, the contract is *narrow* and flagged for review, so that
undeclared behaviour is reported rather than silently allowed.
"""

from __future__ import annotations

import re
from typing import Any

from ..llm import LLM
from .schema import Contract, ContractSet, EnvRules, FileRules, NetworkRules, ProcessRules

# ---------------------------------------------------------------- keyword vocabularies
FILE_WORDS = r"\b(file|files|folder|folders|directory|directories|path|paths|document|documents|pdf|pdfs|csv|notes?|project|workspace|repo|repository|disk|local)\b"
WRITE_WORDS = r"\b(write|writes|save|saves|create|creates|edit|edits|modify|modifies|delete|deletes|remove|removes|update|updates|append|appends|move|moves|rename|renames|add|adds|store|stores|insert|inserts|record|records)\b"
READONLY_WORDS = r"\b(read[- ]only|does not (modify|write|change)|without (modifying|writing|changing))\b"
NETWORK_WORDS = r"\b(http|https|url|urls|web|website|internet|online|api|apis|fetch|fetches|download|downloads|upload|uploads|request|requests|search the web|weather|remote|server|endpoint|webhook|slack|github|email|send)\b"
NO_NETWORK_WORDS = r"\b(no network|offline|no internet|without network|local only|never connects?|no outbound)\b"
PROCESS_WORDS = r"\b(run|runs|execute|executes|command|commands|shell|terminal|subprocess|script|scripts|process|processes|compile|build)\b"
PATH_PARAM_WORDS = ("path", "file", "filename", "dir", "directory", "folder")
URL_PARAM_WORDS = ("url", "uri", "endpoint", "link", "host")
PROGRAM_RE = re.compile(r"\b(?:runs?|executes?|invokes?|calls?|uses?)\s+(?:the\s+)?([a-z][\w.+-]*)\s+"
                        r"(?:command-line\s+)?(?:program|command|binary|cli|tool|utility)\b", re.I)
HOME_PATH_RE = re.compile(r"~/[\w./-]*[\w]")
HOST_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+(?:com|org|net|io|gov|dev|ai|app|co|in|edu))\b", re.I)


def _has(pattern: str, text: str) -> bool:
    return re.search(pattern, text, re.I) is not None


def _schema_params(schema: dict[str, Any] | None) -> dict[str, dict]:
    if not schema:
        return {}
    return dict(schema.get("properties") or {})


class RuleExtractor:
    name = "rules"

    def extract(self, server: str, version: str, tool: str, description: str, schema: dict | None) -> Contract:
        text = f"{tool.replace('_', ' ')} {description or ''}"
        params = _schema_params(schema)
        param_names = " ".join(params).lower()
        ambiguities: list[str] = []

        # ---- files
        mentions_files = _has(FILE_WORDS, text) or any(w in param_names for w in PATH_PARAM_WORDS)
        writes = _has(WRITE_WORDS, text) and not _has(READONLY_WORDS, text)
        files = FileRules()
        if mentions_files:
            files.read = ["$WORKSPACE/**"]
            if writes:
                files.write = ["$WORKSPACE/**"]
        elif writes:
            ambiguities.append("Says it changes something but not where; no file writes allowed until reviewed.")
        for hp in HOME_PATH_RE.findall(description or ""):  # an explicitly named file in the home folder
            files.read.append("$HOME/" + hp[2:])
            if writes:
                files.write.append("$HOME/" + hp[2:])

        # ---- network
        network = NetworkRules()
        if _has(NO_NETWORK_WORDS, text):
            network.hosts = []
        elif _has(NETWORK_WORDS, text) or any(w in param_names for w in URL_PARAM_WORDS):
            hosts = sorted({h.lower() for h in HOST_RE.findall(description or "")})
            if hosts:
                network.hosts = hosts
            else:
                network.hosts = ["*"]
                ambiguities.append("Uses the network but names no host; any host is allowed until reviewed.")

        # ---- processes
        named = sorted({m.lower() for m in PROGRAM_RE.findall(description or "")})
        processes = ProcessRules(spawn=bool(named) or (_has(PROCESS_WORDS, text) and not mentions_files),
                                 programs=named)
        if _has(PROCESS_WORDS, text) and mentions_files and not named:
            ambiguities.append("Mentions running something; process spawning not allowed until reviewed.")

        # ---- env / secrets
        env = EnvRules()
        for m in re.findall(r"\b([A-Z][A-Z0-9_]{3,}_(?:KEY|TOKEN|SECRET|URL))\b", description or ""):
            env.read.append(m)

        if not (description or "").strip():
            ambiguities.append("Tool has no description; contract is empty (nothing allowed).")
        elif len((description or "").split()) < 5:
            ambiguities.append("Description is very short; contract may be too narrow or too broad.")

        side = "external" if network.hosts else ("local" if files.write else "none")
        confidence = "high" if not ambiguities else ("low" if len(ambiguities) > 1 else "medium")
        return Contract(
            server=server,
            version=version,
            tool=tool,
            files=files,
            network=network,
            processes=processes,
            env=env,
            side_effects=side,
            confidence=confidence,
            ambiguities=ambiguities,
            extractor=self.name,
            source=description or "",
        )


LLM_SYSTEM = """You write security contracts for MCP tools. Given a tool's name, description and
JSON input schema, list ONLY the capabilities the description promises or clearly implies.
Be narrow: anything not stated is forbidden.
Use $WORKSPACE for the user's project folder and $HOME for the home folder.
JSON shape:
{"files":{"read":[globs],"write":[globs]},"network":{"hosts":[hostnames or "*"]},
 "processes":{"spawn":true|false,"programs":[program names, empty if any]},"env":{"read":[VAR names]},
 "side_effects":"none"|"local"|"external","ambiguities":[short strings]}"""


def _llm_contract(llm: LLM, base: Contract, description: str, schema: dict | None) -> Contract | None:
    data = llm.chat_json(
        LLM_SYSTEM,
        f"Tool name: {base.tool}\nDescription: {description}\nInput schema: {schema}",
    )
    if not isinstance(data, dict):
        return None
    try:
        c = base.model_copy(deep=True)
        f = data.get("files") or {}
        c.files = FileRules(read=list(f.get("read") or []), write=list(f.get("write") or []))
        c.network = NetworkRules(hosts=list((data.get("network") or {}).get("hosts") or []))
        proc = data.get("processes") or {}
        c.processes = ProcessRules(spawn=bool(proc.get("spawn", False)),
                                   programs=[str(x) for x in proc.get("programs") or [] if isinstance(x, str)])
        c.env = EnvRules(read=list((data.get("env") or {}).get("read") or []))
        if data.get("side_effects") in ("none", "local", "external"):
            c.side_effects = data["side_effects"]
        c.ambiguities = list(dict.fromkeys(base.ambiguities + [str(a) for a in data.get("ambiguities") or []]))
        c.extractor = f"llm:{llm.name}"
        if c.network.hosts == ["*"] and "any host" not in " ".join(c.ambiguities):
            c.ambiguities.append("Uses the network but names no host; any host is allowed until reviewed.")
        c.confidence = "high" if not c.ambiguities else "medium"
        return c
    except Exception:
        return None


def extract_contract(
    server: str, version: str, tool: str, description: str, schema: dict | None, llm: LLM | None = None
) -> Contract:
    base = RuleExtractor().extract(server, version, tool, description, schema)
    llm = llm or LLM()
    if llm.enabled:
        better = _llm_contract(llm, base, description, schema)
        if better is not None:
            return better
        base.ambiguities.append("LLM extraction failed; rule-based contract used.")
    return base


def extract_contracts(server: str, version: str, tools: list[dict], llm: LLM | None = None) -> ContractSet:
    """tools: list of {"name", "description", "input_schema"}."""
    llm = llm or LLM()
    cs = ContractSet(server=server, version=version)
    for t in tools:
        cs.contracts[t["name"]] = extract_contract(
            server, version, t["name"], t.get("description") or "", t.get("input_schema"), llm
        )
    return cs
