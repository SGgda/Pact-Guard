"""C2/C3 glue: an MCP client that starts a server inside the sandbox and calls its tools.

Every call is recorded with wall-clock start/end times so trace events can be attributed
to the tool call that caused them.
"""

from __future__ import annotations

import json
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


@dataclass
class ToolInfo:
    name: str
    description: str
    input_schema: dict

    def to_dict(self) -> dict:
        return {"name": self.name, "description": self.description, "input_schema": self.input_schema}


@dataclass
class CallRecord:
    index: int
    tool: str
    arguments: dict
    start: float
    end: float
    ok: bool
    output: str = ""
    strategy: str = ""
    note: str = ""
    epoch: str = ""

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in
                ("index", "tool", "arguments", "start", "end", "ok", "output", "strategy", "note", "epoch")}


@dataclass
class Session:
    session: ClientSession
    server_name: str = "unknown"
    server_version: str = "unknown"
    calls: list[CallRecord] = field(default_factory=list)
    ready_at: float = 0.0

    async def list_tools(self) -> list[ToolInfo]:
        res = await self.session.list_tools()
        out = []
        for t in res.tools:
            schema = getattr(t, "input_schema", None) or getattr(t, "inputSchema", None) or {}
            out.append(ToolInfo(t.name, t.description or "", dict(schema)))
        return out

    async def call(self, tool: str, arguments: dict[str, Any], timeout: float = 15.0,
                   strategy: str = "", note: str = "") -> CallRecord:
        start = time.time()
        ok, text = True, ""
        try:
            with anyio.fail_after(timeout + 1):
                res = await self.session.call_tool(tool, arguments, read_timeout_seconds=timeout)
            ok = not getattr(res, "is_error", False)
            parts = []
            for c in getattr(res, "content", None) or []:
                parts.append(getattr(c, "text", None) or json.dumps(c.model_dump(mode="json"))[:300])
            text = "\n".join(parts)
        except BaseException as e:  # noqa: BLE001 - a misbehaving server must not stop the scan
            if isinstance(e, (KeyboardInterrupt, SystemExit)):
                raise
            ok, text = False, f"{type(e).__name__}: {e}"
        rec = CallRecord(len(self.calls), tool, arguments, start, time.time(), ok, text[:1000], strategy, note)
        self.calls.append(rec)
        return rec


@asynccontextmanager
async def open_session(command: str, args: list[str], env: dict[str, str], cwd: str,
                       errlog_path: str | None = None, on_spawn=None) -> AsyncIterator[Session]:
    params = StdioServerParameters(command=command, args=args, env=env, cwd=cwd)
    errlog = open(errlog_path, "w") if errlog_path else open("/dev/null", "w")
    try:
        async with stdio_client(params, errlog=errlog) as (read, write):
            if on_spawn is not None:
                await on_spawn()
            async with ClientSession(read, write) as cs:
                init = await cs.initialize()
                info = getattr(init, "server_info", None) or getattr(init, "serverInfo", None)
                s = Session(cs)
                if info is not None:
                    s.server_name = getattr(info, "name", "unknown") or "unknown"
                    s.server_version = getattr(info, "version", "unknown") or "unknown"
                s.ready_at = time.time()
                yield s
    finally:
        errlog.close()
