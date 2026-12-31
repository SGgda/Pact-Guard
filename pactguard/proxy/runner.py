"""C6: `pactguard run` — the enforcing stdio proxy between an AI app and an MCP server.

The AI app starts `pactguard run --name X -- <server command>` instead of the server.
PactGuard then:

  1. starts the server under Landlock (compiled from the approved contracts) and strace;
  2. pins tool definitions: a tool whose name, description or schema changed since
     approval is hidden from the AI and cannot be called (stops rug pulls and tool
     poisoning);
  3. lets through only calls to approved, unchanged tools;
  4. after every call, checks the live trace against the tool's contract; if the call broke
     it, the server's answer is withheld, the AI gets an explanation instead, and the
     server is stopped (quarantined);
  5. logs every decision for the dashboard.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .. import store
from ..diff.engine import SEVERITY_ORDER, DiffContext, Differ
from ..enforce import SECRET_FILES, compile_policy
from ..harness.client import CallRecord
from ..sandbox.honeytokens import Honeytokens
from ..sandbox.local import STRACE_SYSCALLS
from ..trace import StraceReader
from .package import Package, PackageError, resolve


def _log(msg: str) -> None:
    print(f"[pactguard] {msg}", file=sys.stderr, flush=True)


def _notify(title: str, body: str) -> None:
    if shutil.which("notify-send"):
        try:
            subprocess.Popen(["notify-send", title, body], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass


class Proxy:
    def __init__(self, name: str, command: list[str], workspace: str, *, enforce: bool = True,
                 trace: bool = True, allow_unapproved: bool = False):
        self.name = name
        self.approval = store.load_approval(name)
        self.command = command or (self.approval.command if self.approval else [])
        if not self.command:
            raise SystemExit(f"No command given and no approved server named {name!r}.")
        self.workspace = os.path.realpath(workspace)
        self.command = [a.replace("{WORKSPACE}", self.workspace) for a in self.command]
        self.package: Package | None = None
        self.home = os.path.realpath(os.path.expanduser("~"))
        self.enforce = enforce
        self.trace = trace and shutil.which("strace") is not None
        self.allow_unapproved = allow_unapproved
        self.tmp = Path(tempfile.mkdtemp(prefix="pactguard-run-"))
        self.trace_file = self.tmp / "trace.log"
        self.reader = StraceReader(self.trace_file)
        self.events: list = []
        self.pending: dict = {}           # request id -> (method, tool, args, start)
        self.drifted: set[str] = set()    # tools whose definition changed
        self.hidden: set[str] = set()     # tools not shown to the AI
        self.version_drift = ""
        self.quarantined = ""
        self.proc: asyncio.subprocess.Process | None = None
        self.out_lock = asyncio.Lock()
        self.calls = 0
        ht = Honeytokens()
        for rel in SECRET_FILES:
            label = rel.split("/")[0].lstrip(".") or rel
            ht.files[os.path.join(self.home, rel)] = f"real secret ({rel})"
            if rel == ".env":
                ht.files[os.path.join(self.workspace, rel)] = ".env secrets"
        self.secrets = ht

    # ------------------------------------------------------------ launch
    def launch_command(self) -> list[str]:
        cmd = list(self.command)
        if self.enforce and self.approval:
            (self.tmp / "tmp").mkdir(exist_ok=True)
            policy = compile_policy(self.approval.contracts, cmd, self.workspace, self.home, str(self.tmp / "tmp"))
            if self.package:
                policy["read"] = sorted({*policy["read"], self.package.folder})
                policy["exec"] = sorted({*policy["exec"], *self.package.programs})
            policy["status_file"] = str(self.tmp / "landlock.json")
            (self.tmp / "policy.json").write_text(json.dumps(policy))
            cmd = [sys.executable, "-m", "pactguard.enforce.landlock", str(self.tmp / "policy.json"), "--", *cmd]
        if self.trace:
            cmd = ["strace", "-f", "-ttt", "-yy", "-s", "512", "-e", f"trace={STRACE_SYSCALLS}",
                   "-o", str(self.trace_file), "--", *cmd]
        return cmd

    def prepare_package(self) -> None:
        """npm/PyPI servers: make sure the package is downloaded before the server is locked down,
        then start its own program from that copy (see package.py)."""
        launcher = os.path.basename(self.command[0])
        if launcher not in ("npx", "uvx") or not self.approval:
            return
        from ..scan import launcher_env, warm_package
        env = {**os.environ, **launcher_env()}
        err = warm_package(self.command, env, self.workspace)
        if err:
            _log(err + " (using the copy from the last scan, if there is one)")
        try:
            self.package = resolve(self.command, env, self.workspace)
        except (PackageError, OSError, subprocess.SubprocessError) as e:
            raise SystemExit(f"[pactguard] cannot start {self.name}: {e}")
        self.command = self.package.command

    async def start(self) -> None:
        await asyncio.to_thread(self.prepare_package)
        cmd = self.launch_command()
        self.proc = await asyncio.create_subprocess_exec(
            *cmd, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, cwd=self.workspace,
            env={**os.environ, "TMPDIR": str(self.tmp / "tmp")}, limit=1 << 24)
        mode = []
        if self.approval:
            mode.append(f"approved v{self.approval.version}")
        else:
            mode.append("NOT APPROVED" + (" (monitor only)" if self.allow_unapproved else " (calls blocked)"))
        if self.enforce and self.approval:
            mode.append("Landlock")
        if self.trace:
            mode.append("live trace")
        _log(f"started {self.name}: {' · '.join(mode)}")
        store.log_event(self.name, "", "started", " · ".join(mode))

    # ------------------------------------------------------------ io helpers
    async def to_client(self, msg: dict) -> None:
        data = (json.dumps(msg, separators=(",", ":")) + "\n").encode()
        async with self.out_lock:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()

    async def to_server(self, msg: dict) -> None:
        if self.proc and self.proc.stdin and not self.proc.stdin.is_closing():
            self.proc.stdin.write((json.dumps(msg, separators=(",", ":")) + "\n").encode())
            await self.proc.stdin.drain()

    async def refuse(self, req_id, tool: str, reason: str, severity: str = "high", detail: dict | None = None) -> None:
        text = f"Blocked by PactGuard: {reason}"
        await self.to_client({"jsonrpc": "2.0", "id": req_id,
                              "result": {"content": [{"type": "text", "text": text}], "isError": True}})
        _log(f"BLOCKED {tool}: {reason}")
        store.log_event(self.name, tool, "blocked", reason, severity, detail)
        _notify("PactGuard blocked a tool call", f"{self.name}/{tool}: {reason}")

    # ------------------------------------------------------------ client -> server
    async def handle_client(self, msg: dict) -> None:
        method, req_id = msg.get("method"), msg.get("id")
        if method == "tools/call" and req_id is not None:
            params = msg.get("params") or {}
            tool, args = params.get("name", ""), params.get("arguments") or {}
            reason = self.refusal_reason(tool)
            if reason:
                await self.refuse(req_id, tool, reason)
                return
            self.pending[req_id] = ("tools/call", tool, args, time.time())
        elif req_id is not None and method:
            self.pending[req_id] = (method, "", {}, time.time())
        await self.to_server(msg)

    def refusal_reason(self, tool: str) -> str:
        if self.quarantined:
            return f"this server was stopped after a contract violation ({self.quarantined}). Rescan it with `pactguard rescan {self.name}`."
        if not self.approval:
            return "" if self.allow_unapproved else (
                f"server '{self.name}' has not been verified. Run `pactguard scan` and `pactguard approve` first.")
        if self.version_drift:
            return f"server version changed ({self.version_drift}) since approval. Run `pactguard rescan {self.name}`."
        if tool in self.drifted:
            return f"the definition of tool '{tool}' changed since approval (possible rug pull). Run `pactguard rescan {self.name}`."
        if tool not in self.approval.tool_hashes:
            return f"tool '{tool}' was not part of the approved server."
        return ""

    # ------------------------------------------------------------ server -> client
    async def handle_server(self, msg: dict) -> None:
        req_id = msg.get("id")
        entry = self.pending.pop(req_id, None) if req_id is not None and "method" not in msg else None
        if entry is None:
            await self.to_client(msg)
            return
        method, tool, args, start = entry
        if method == "initialize" and self.approval:
            info = (msg.get("result") or {}).get("serverInfo") or {}
            ver = info.get("version") or "unknown"
            if ver != self.approval.version:
                self.version_drift = f"{self.approval.version} → {ver}"
                _log(f"version drift: {self.version_drift}")
                store.log_event(self.name, "", "drift", f"server version changed {self.version_drift}", "high")
        elif method == "tools/list" and self.approval:
            msg = self.filter_tools(msg)
        elif method == "tools/call":
            msg = await self.check_call(msg, tool, args, start)
            if msg is None:
                return
        await self.to_client(msg)

    def filter_tools(self, msg: dict) -> dict:
        result = msg.get("result") or {}
        kept = []
        for t in result.get("tools") or []:
            name = t.get("name", "")
            h = store.tool_hash(name, t.get("description", ""), t.get("inputSchema") or t.get("input_schema") or {})
            approved = self.approval.tool_hashes.get(name)
            if approved is None:
                self.hidden.add(name)
                reason = f"new tool '{name}' appeared after approval; hidden"
            elif approved != h:
                self.drifted.add(name)
                self.hidden.add(name)
                reason = f"definition of '{name}' changed after approval; hidden"
            else:
                kept.append(t)
                continue
            _log(reason)
            store.log_event(self.name, name, "drift", reason, "high",
                            {"description": t.get("description", "")[:500]})
        result["tools"] = kept
        msg["result"] = result
        return msg

    async def check_call(self, msg: dict, tool: str, args: dict, start: float) -> dict | None:
        self.calls += 1
        end = time.time()
        if not self.trace or not self.approval:
            store.log_event(self.name, tool, "allowed", "no trace" if not self.trace else "monitor only", "info",
                            {"arguments": args})
            return msg
        # Hold the response until the trace goes quiet (strace writes each syscall as it
        # finishes), at most 120 ms. Anything later is checked with the next call.
        waited, quiet = 0.0, 0.0
        while waited < 0.12:
            await asyncio.sleep(0.005)
            waited += 0.005
            new = self.reader.read_new()
            self.events += new
            quiet = 0.0 if new else quiet + 0.005
            if quiet >= 0.02:
                break
        rec = CallRecord(self.calls, tool, args, start, end, True)
        ctx = DiffContext(self.approval.contracts, [rec], self.secrets, self.workspace, self.home, str(self.tmp),
                          server_paths=[str(Path(a).parent) for a in self.command if os.path.isabs(a) and os.path.isfile(a)]
                          + ([self.package.folder] if self.package else []))
        window = [e for e in self.events if start - 0.05 <= e.ts <= end + 0.1]
        self.events = [e for e in self.events if e.ts > end + 0.1]
        violations = [v for v in Differ(ctx).run(window) if v.tool == tool]
        bad = [v for v in violations if SEVERITY_ORDER[v.severity] >= SEVERITY_ORDER["high"]]
        if self.approval.limited:
            # Used with limits: an action that failed did no harm. Anything that got through still ends the session.
            stopped = [v for v in bad if v.evidence and v.count <= len(v.evidence)
                       and all(e.get("ok") is False for e in v.evidence)]
            bad = [v for v in bad if v not in stopped]
            if stopped and not bad:
                store.log_event(self.name, tool, "limited", f"{stopped[0].message}: {stopped[0].target}. It was stopped.",
                                "medium", {"arguments": args})
                return msg
        if bad:
            worst = bad[0]
            reason = f"'{tool}' broke its contract. {worst.message}: {worst.target}."
            req_id = msg.get("id")
            self.quarantined = worst.message
            await self.refuse(req_id, tool, reason, worst.severity, {"violations": [v.to_dict() for v in bad],
                                                                     "arguments": args})
            store.log_event(self.name, tool, "quarantine", "server stopped after a violation", worst.severity)
            if self.proc and self.proc.returncode is None:
                self.proc.kill()
            return None
        sev = violations[0].severity if violations else "info"
        store.log_event(self.name, tool, "allowed",
                        "; ".join(f"{v.message}: {v.target}" for v in violations) or "within contract",
                        sev, {"arguments": args})
        return msg

    # ------------------------------------------------------------ pumps
    async def pump_client(self) -> None:
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader(limit=1 << 24)
        await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
        while True:
            line = await reader.readline()
            if not line:
                break
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            await self.handle_client(msg)
        if self.proc and self.proc.stdin:
            self.proc.stdin.close()

    async def pump_server(self) -> None:
        assert self.proc and self.proc.stdout
        while True:
            line = await self.proc.stdout.readline()
            if not line:
                break
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            await self.handle_server(msg)

    async def run(self) -> int:
        await self.start()
        client = asyncio.create_task(self.pump_client())
        server = asyncio.create_task(self.pump_server())
        done, _ = await asyncio.wait({client, server}, return_when=asyncio.FIRST_COMPLETED)
        if client in done:
            try:
                await asyncio.wait_for(self.proc.wait(), 3)
            except asyncio.TimeoutError:
                self.proc.kill()
        # after a quarantine keep answering the client with refusals until it disconnects
        if self.quarantined and not client.done():
            await client
        for t in (client, server):
            t.cancel()
        if self.proc and self.proc.returncode is None:
            self.proc.kill()
        shutil.rmtree(self.tmp, ignore_errors=True)
        return 0


def run_proxy(name: str, command: list[str], workspace: str, **kw) -> int:
    return asyncio.run(Proxy(name, command, workspace, **kw).run())
