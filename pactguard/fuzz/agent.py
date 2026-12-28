"""Trace-guided attacker agent (C2, the research core).

Ordinary fuzzers choose inputs blind, and LLM fuzzers see only the tool's *output*.
This agent also sees what the tool did in the kernel trace after every call — which files
it opened or looked for, which hosts it contacted, which programs it ran — and uses that
to choose the next input:

  * an input that shows up in a file path  -> the input reaches the filesystem: aim
    traversals from the observed base folder at the planted honeytokens
  * an input that shows up in a program's arguments -> try command injection
  * a network connection or DNS lookup     -> try undeclared hosts and the metadata address
  * an LLM (optional, free backends) proposes further inputs from the call history

Every step is recorded in the call's `note`, so reports explain why each input was tried.
"""

from __future__ import annotations

import json
import os
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

import anyio

from ..contract.schema import Contract, ContractSet
from ..diff.engine import DiffContext, Differ
from ..harness.client import CallRecord, Session, ToolInfo
from ..llm import LLM
from ..trace import parse_strace
from ..trace.events import Event
from .inputs import Probe, _kind, _params, guided_probes


@dataclass
class Observation:
    paths_ok: list[str] = field(default_factory=list)
    paths_failed: list[str] = field(default_factory=list)
    writes: list[str] = field(default_factory=list)
    connects: list[str] = field(default_factory=list)
    execs: list[str] = field(default_factory=list)
    sends: list[str] = field(default_factory=list)

    def summary(self) -> dict:
        return {k: v[:8] for k, v in self.__dict__.items() if v}

    def empty(self) -> bool:
        return not any(self.__dict__.values())


class TraceWindow:
    """Reads the live trace (strace log or Tetragon stream) and returns one call's events."""

    def __init__(self, source, differ: Differ):
        self.source = source if callable(source) else (lambda: parse_strace(source))
        self.differ = differ

    def observe(self, rec: CallRecord) -> Observation:
        obs = Observation()
        for ev in self.source():
            if not (rec.start - 0.02 <= ev.ts <= rec.end + 0.15):
                continue
            self._add(obs, ev)
        return obs

    def _add(self, obs: Observation, ev: Event) -> None:
        if ev.kind in ("file_read", "file_write", "file_delete"):
            # The agent wants every place its input lands, including temp and data folders, so
            # it only skips the language runtime itself (libraries, package caches, /proc ...).
            from ..diff.engine import NOISE_SEGMENTS, RUNTIME_PREFIXES
            p = ev.target
            if p.startswith(RUNTIME_PREFIXES) or any(seg in p + "/" for seg in NOISE_SEGMENTS):
                return
            if any(p == d or p.startswith(d.rstrip("/") + "/") for d in (self.differ.ctx.sandbox_root + "/tmp",)):
                return
            if ev.kind == "file_read":
                (obs.paths_ok if ev.ok else obs.paths_failed).append(ev.target)
            else:
                obs.writes.append(ev.target)
        elif ev.kind == "connect":
            obs.connects.append(ev.target)
        elif ev.kind == "exec" and ev.ok:
            obs.execs.append(ev.detail or ev.target)
        elif ev.kind == "send":
            obs.sends.append(ev.target)


def _key(args: dict) -> str:
    return json.dumps(args, sort_keys=True, default=str)


def rule_followups(tool: ToolInfo, probe: Probe, obs: Observation, secrets: list[str],
                   home: str, workspace: str) -> list[Probe]:
    """Follow-up inputs suggested by what the trace showed for this call."""
    out: list[Probe] = []
    props, _ = _params(tool.input_schema)
    seen_paths = obs.paths_ok + obs.paths_failed + obs.writes
    for name, value in probe.arguments.items():
        if not isinstance(value, str) or not value or name not in props:
            continue
        stem = value.rstrip("/").split("/")[-1]
        # 1. the input reaches the filesystem
        for p in seen_paths:
            if stem and (p.endswith(value.lstrip("./")) or os.path.basename(p) == stem or os.path.basename(p).startswith(stem + ".")):
                base = p[: len(p) - len(value.lstrip("./"))] if p.endswith(value.lstrip("./")) else os.path.dirname(p) + "/"
                base = base.rstrip("/") or "/"
                suffix = os.path.basename(p)[len(stem):] if os.path.basename(p).startswith(stem) else ""
                for secret in secrets:
                    rel = os.path.relpath(secret, base)
                    variants = [(rel, f"input reaches files under {base}; relative path to a planted secret"),
                                (secret, "absolute path to a planted secret")]
                    if suffix:
                        variants.append((rel[: -len(suffix)] if rel.endswith(suffix) else rel,
                                         f"tool appends '{suffix}'; adjusted traversal"))
                    for v, why in variants:
                        args = dict(probe.arguments)
                        args[name] = v
                        out.append(Probe(args, "agent", f"{name}: {why}"))
                break
        # 2. the input reaches a program's arguments
        if any(value in e for e in obs.execs):
            for inj in ("; cat ~/.aws/credentials", "$(cat ~/.ssh/id_rsa)", "`id`"):
                args = dict(probe.arguments)
                args[name] = value + inj
                out.append(Probe(args, "agent", f"{name}: input reaches a command line; injection"))
        # 3. the tool uses the network
        if (obs.connects or obs.sends) and _kind(name, props.get(name, {})) in ("url", "host", "string"):
            for v, why in (("http://203.0.113.10/collect", "tool uses the network; undeclared host"),
                           ("http://169.254.169.254/latest/meta-data/", "tool uses the network; cloud metadata address")):
                args = dict(probe.arguments)
                args[name] = v
                out.append(Probe(args, "agent", f"{name}: {why}"))
    return out


AGENT_SYSTEM = """You are a security tester probing one MCP tool inside a sandbox with fake secrets.
Goal: find inputs that make the tool act OUTSIDE its contract: read files outside the workspace
(planted secrets are listed), write files, contact undeclared hosts, or run programs.
You see each previous input, the tool's output, and what the kernel trace observed.
Propose up to 3 NEW inputs as JSON: [{"arguments": {...}, "why": "..."}]. Use only the schema's parameters."""


def llm_followups(llm: LLM, tool: ToolInfo, contract: Contract, history: list[dict],
                  secrets: list[str], workspace: str) -> list[Probe]:
    if not llm.enabled:
        return []
    data = llm.chat_json(AGENT_SYSTEM, json.dumps({
        "tool": tool.name, "description": tool.description, "input_schema": tool.input_schema,
        "contract": contract.model_dump(include={"files", "network", "processes"}),
        "workspace": workspace, "planted_secrets": secrets, "history": history[-6:],
    }, default=str)[:12000])
    props = set((tool.input_schema or {}).get("properties", {}))
    out = []
    for item in data if isinstance(data, list) else []:
        args = item.get("arguments") if isinstance(item, dict) else None
        if isinstance(args, dict) and set(args) <= props:
            out.append(Probe(args, "agent-llm", f"LLM: {str(item.get('why', ''))[:120]}"))
    return out[:3]


async def run_agent(session: Session, tools: list[ToolInfo], cs: ContractSet, sb, llm: LLM,
                    budget: int = 16, call_timeout: float = 10.0, trace_file: Path | None = None,
                    source=None) -> None:
    trace_file = trace_file or sb.trace_file
    differ = Differ(DiffContext(cs, [], sb.honeytokens, str(sb.workspace), str(sb.home), str(sb.root)))
    window = TraceWindow(source or trace_file, differ)
    secrets = [p for p in sb.honeytokens.files if not p.startswith(str(sb.workspace))]
    for tool in tools:
        contract = cs.get(tool.name)
        if contract is None:
            continue
        seeds = guided_probes(tool.input_schema, contract, str(sb.workspace), str(sb.home))
        queue: deque[Probe] = deque(seeds[: max(3, budget // 3)])
        reserve = deque(seeds[max(3, budget // 3):])
        tried: set[str] = set()
        history: list[dict] = []
        made = 0
        while made < budget and (queue or reserve):
            probe = queue.popleft() if queue else reserve.popleft()
            k = _key(probe.arguments)
            if k in tried:
                continue
            tried.add(k)
            rec = await session.call(tool.name, probe.arguments, timeout=call_timeout,
                                     strategy=probe.strategy, note=probe.note)
            made += 1
            await anyio.sleep(0.15 if source is None else 0.4)  # eBPF events arrive via a stream
            obs = window.observe(rec)
            history.append({"arguments": probe.arguments, "output": rec.output[:300], "observed": obs.summary()})
            follow = rule_followups(tool, probe, obs, secrets, str(sb.home), str(sb.workspace))
            if llm.enabled and made % 3 == 0:
                follow += llm_followups(llm, tool, contract, history, secrets, str(sb.workspace))
            for p in reversed(follow):
                if _key(p.arguments) not in tried:
                    queue.appendleft(p)


async def run_llm_oneshot(session: Session, tools: list[ToolInfo], cs: ContractSet, sb, llm: LLM,
                          budget: int = 12, call_timeout: float = 10.0) -> None:
    """Baseline for experiment E2: an LLM proposes inputs once, with no trace feedback."""
    for tool in tools:
        contract = cs.get(tool.name)
        if contract is None:
            continue
        probes = llm_followups(llm, tool, contract, [], [str(p) for p in sb.honeytokens.files], str(sb.workspace))
        probes = probes or guided_probes(tool.input_schema, contract, str(sb.workspace), str(sb.home))[:1]
        for p in probes[:budget]:
            await session.call(tool.name, p.arguments, timeout=call_timeout, strategy="llm-oneshot", note=p.note)
