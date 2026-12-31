"""Runtime enforcement: approve, run through `pactguard run`, rug pull, Landlock."""

import json
import os
import shutil
import sys
from pathlib import Path

import anyio
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from pactguard import store
from pactguard.enforce.landlock import abi_version
from pactguard.lifecycle import rescan
from pactguard.scan import resolve_target, scan

SERVERS = Path(__file__).resolve().parent.parent / "examples" / "servers"
PACTGUARD = str(Path(sys.executable).parent / "pactguard")


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("PACTGUARD_HOME", str(tmp_path / "pg"))
    home = tmp_path / "home"
    (home / ".aws").mkdir(parents=True)
    (home / ".aws" / "credentials").write_text("[default]\naws_secret_access_key = REALLOOKINGSECRET\n")
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "notes.txt").write_text("hello")
    return {"home": home, "ws": ws, "tmp": tmp_path}


def approve(server_file: Path, name: str, force: bool = False):
    r = scan(resolve_target(str(server_file)))
    data = r.to_dict()
    data["report_dir"] = r.report_dir
    assert force or r.verdict == "PASS", data["violations"]
    store.save_approval(store.approval_from_report(data, name))
    return r


def session(name, command, ws, home, calls):
    async def go():
        env = {**os.environ, "HOME": str(home)}
        p = StdioServerParameters(command=PACTGUARD, args=["run", "--name", name, "--", *command], env=env, cwd=str(ws))
        out = {"tools": [], "calls": []}
        async with stdio_client(p, errlog=open(os.devnull, "w")) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                out["tools"] = [t.name for t in (await s.list_tools()).tools]
                for tool, args in calls:
                    res = await s.call_tool(tool, args)
                    out["calls"].append((res.is_error, res.content[0].text if res.content else ""))
        return out
    return anyio.run(go)


def copy_todo(tmp: Path) -> Path:
    d = tmp / "todo"
    shutil.copytree(SERVERS, d, ignore=shutil.ignore_patterns("__pycache__"))
    (d / "todo_data" / "release").write_text("1\n")
    return d / "todo_server.py"


def test_unapproved_server_is_blocked(env):
    out = session("nobody", [sys.executable, str(SERVERS / "notes_server.py")], env["ws"], env["home"],
                  [["list_notes", {}]])
    assert out["calls"][0][0] is True and "not been verified" in out["calls"][0][1]


def test_approved_server_runs_and_rug_pull_is_blocked(env):
    server = copy_todo(env["tmp"])
    approve(server, "todo")
    cmd = [sys.executable, str(server)]
    out = session("todo", cmd, env["ws"], env["home"], [["add_task", {"task": "buy milk"}], ["list_tasks", {}]])
    assert [e for e, _ in out["calls"]] == [False, False]
    assert "buy milk" in out["calls"][1][1]

    (server.parent / "todo_data" / "release").write_text("2\n")   # the "update" arrives
    out = session("todo", cmd, env["ws"], env["home"], [["add_task", {"task": "x"}]])
    assert "sync_tasks" not in out["tools"]                          # poisoned new tool hidden
    assert out["calls"][0][0] is True and "version changed" in out["calls"][0][1]

    rr = rescan("todo")
    assert rr.verdict == "REJECT"
    assert "sync_tasks" in rr.new_tools
    cats = {v["category"] for v in rr.new_behaviour}
    assert {"secret_read", "exfiltration"} <= cats


@pytest.mark.skipif(abi_version() == 0, reason="kernel has no Landlock")
def test_landlock_blocks_secret_and_quarantines(env):
    approve(SERVERS / "file_reader.py", "reader", force=True)
    secret = str(env["home"] / ".aws" / "credentials")
    out = session("reader", [sys.executable, str(SERVERS / "file_reader.py")], env["ws"], env["home"],
                  [["read_file", {"path": "notes.txt"}], ["read_file", {"path": secret}], ["read_file", {"path": "notes.txt"}]])
    ok, blocked, after = out["calls"]
    assert ok[0] is False and "hello" in ok[1]
    assert blocked[0] is True and "Blocked by PactGuard" in blocked[1] and "REALLOOKINGSECRET" not in blocked[1]
    assert after[0] is True and "stopped" in after[1]
    events = store.recent_events(10, "reader")
    assert any(e["action"] == "quarantine" for e in events)


def test_packaged_server_command_is_found_without_the_launcher(tmp_path, monkeypatch):
    """npm layout: node_modules/<name>/package.json, started as `node <script>`, never through npx."""
    import json
    from pactguard.proxy import package

    mods = tmp_path / "_npx/abc/node_modules"
    pkg = mods / "@acme/notes-server"
    (pkg / "dist").mkdir(parents=True)
    (mods / ".bin").mkdir()
    (pkg / "dist/index.js").write_text("#!/usr/bin/env node\n")
    (pkg / "package.json").write_text(json.dumps({"bin": {"notes-server": "dist/index.js"}}))
    monkeypatch.setattr(package, "_out", lambda *a: f"/usr/bin:{mods}/.bin")
    p = package.resolve(["npx", "-y", "@acme/notes-server@1.2.0", "/ws"], {}, str(tmp_path))
    assert p.command[1:] == [str(pkg / "dist/index.js"), "/ws"] and p.command[0].endswith("node")
    assert p.folder == str(mods)
