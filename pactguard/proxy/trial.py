"""Does an approved server still start under enforcement? Used before `use with limits`."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def starts(name: str, timeout: float = 60) -> str:
    """Start it the way an AI app would, in an empty folder, and list its tools. Returns "" or the problem."""
    folder = tempfile.mkdtemp(prefix="pg-trial-")

    async def go() -> str:
        p = StdioServerParameters(command=sys.executable, cwd=folder,
                                  args=["-m", "pactguard.cli", "run", "--name", name, "--workspace", folder],
                                  env={**os.environ, "PACTGUARD_TRIAL": "1"})
        with anyio.fail_after(timeout):
            async with stdio_client(p, errlog=open(os.devnull, "w")) as (r, w):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    return "" if (await s.list_tools()).tools else "it offered no tools"

    try:
        return anyio.run(go)
    except BaseException as e:  # noqa: BLE001  (the MCP client raises exception groups)
        if isinstance(e, KeyboardInterrupt):
            raise
        return "it did not answer in time" if isinstance(e, TimeoutError) else "it stopped while starting"
    finally:
        shutil.rmtree(folder, ignore_errors=True)
