"""Adding servers to AI apps, and the Mac command (run here against stand-ins for orb and osascript)."""

import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from pactguard import connect, store
from pactguard.contract.schema import ContractSet

ROOT = Path(__file__).resolve().parents[1]


def approve(name="notes"):
    store.save_approval(store.Approval(name=name, target="demo", command=["true"], server_name=name, version="1",
                                       contracts=ContractSet(server=name), tool_hashes={}))


@pytest.fixture()
def linux(tmp_path, monkeypatch):
    monkeypatch.setenv("PACTGUARD_HOME", str(tmp_path / "pg"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    for v in ("PACTGUARD_HOST", "PACTGUARD_HOST_WORKSPACE", "PACTGUARD_BRIDGE", "PACTGUARD_HOST_COMMAND"):
        monkeypatch.delenv(v, raising=False)
    (tmp_path / "home").mkdir()
    approve()
    return tmp_path


def test_connect_keeps_other_servers_and_a_backup(linux):
    cfg = connect.client_config_path("cursor")
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"theme": "x", "mcpServers": {"other": {"command": "a"}}}))
    connect.connect("notes", "cursor")
    data = json.loads(cfg.read_text())
    assert data["theme"] == "x" and data["mcpServers"]["other"] == {"command": "a"}
    assert data["mcpServers"]["notes"]["args"] == ["run", "--name", "notes", "--workspace", str(linux / "home/PactGuard")]
    assert "notes" not in cfg.with_name("mcp.json.pactguard-backup").read_text()
    assert connect.connections() == {"notes": ["cursor"]}
    connect.disconnect("notes", "cursor")
    assert set(json.loads(cfg.read_text())["mcpServers"]) == {"other"} and connect.connections() == {}


def test_connect_refuses_bad_input(linux):
    cfg = connect.client_config_path("cursor")
    cfg.parent.mkdir(parents=True)
    cfg.write_text("{ broken")
    with pytest.raises(connect.ConnectError, match="nothing was changed"):
        connect.connect("notes", "cursor")
    assert cfg.read_text() == "{ broken"
    for args in (("nope", "cursor"), ("notes", "word"), ("../x", "cursor"), ("notes", "cursor", str(linux / "home")),
                 ("notes", "cursor", "relative")):
        with pytest.raises(connect.ConnectError):
            connect.connect(*args)


def test_dashboard_only_answers_this_computer(linux):
    from pactguard.web.app import app
    c = TestClient(app)
    assert c.get("/api/apps").status_code == 200
    assert c.get("/api/apps", headers={"Host": "evil.example"}).status_code == 403
    body = {"name": "notes", "client": "cursor"}
    assert c.post("/api/connect", json=body, headers={"Origin": "https://evil.example"}).status_code == 403
    assert not connect.client_config_path("cursor").exists()
    assert c.post("/api/connect", json=body, headers={"Origin": "http://testserver"}).status_code == 200
    assert c.get("/api/overview").json()["approved"][0]["apps"] == ["cursor"]
    assert c.post("/api/scans", json={"target": "npm:x", "arguments": ["$(id)"]}).status_code == 400


# ------------------------------------------------------------------ the Mac command
@pytest.fixture()
def mac(tmp_path, monkeypatch):
    """A pretend Mac: `orb` runs the command here, `osascript` runs edit_config.js with node."""
    if not shutil.which("node"):
        pytest.skip("needs node")
    home, bin_ = tmp_path / "mac", tmp_path / "bin"
    (home / ".local/share/pactguard").mkdir(parents=True)
    (home / ".local/bin").mkdir(parents=True)
    bin_.mkdir()
    shutil.copy(ROOT / "mac/edit_config.js", home / ".local/share/pactguard/")
    shutil.copy(ROOT / "mac/pactguard", home / ".local/bin/pactguard")
    exe = Path(sys.executable).parent / "pactguard"

    def tool(name, text):
        (bin_ / name).write_text(text)
        (bin_ / name).chmod(0o755)

    tool("orb", f"""#!{sys.executable}
import os, sys
a = [{str(exe)!r} if x == "/usr/local/bin/pactguard" else x for x in sys.argv[1:]]
assert a[:2] == ["-m", "pactguard-app"], a
os.environ["HOME"] = {str(tmp_path / "vmhome")!r}
os.execv(a[2], a[2:])
""")
    tool("osascript", f"""#!/bin/bash
if [ "$1" = -l ]; then f="$3"; shift 3
  exec node -e 'eval(require("fs").readFileSync(process.argv[1],"utf8"));
    console.log(edit(require("fs").readFileSync(0,"utf8"), ...process.argv.slice(2)))' "$f" "$@"
fi
echo "${{@: -2}}" >> {tmp_path}/notifications
""")
    tool("open", f'#!/bin/bash\necho "$1" > {tmp_path}/opened\n')
    monkeypatch.setenv("PACTGUARD_HOME", str(tmp_path / "pg"))
    approve()
    env = {"HOME": str(home), "PATH": f"{bin_}:/usr/bin:/bin:{Path(shutil.which('node')).parent}",
           "PACTGUARD_HOME": str(tmp_path / "pg")}

    def run(*args, **kw):
        return subprocess.run([str(home / ".local/bin/pactguard"), *args], env=env, cwd="/", capture_output=True,
                              text=True, timeout=90, **kw)
    run.env, run.home, run.tmp = env, home, tmp_path
    return run


CLAUDE = "Library/Application Support/Claude/claude_desktop_config.json"


def test_mac_install_and_uninstall(mac):
    cfg = mac.home / CLAUDE
    cfg.parent.mkdir(parents=True)
    cfg.write_text('{"globalShortcut": "x", "mcpServers": {"other": {"command": "a"}}}')
    r = mac("install", "notes", "--client", "claude-desktop")
    assert r.returncode == 0, r.stderr
    data = json.loads(cfg.read_text())
    assert data["globalShortcut"] == "x" and "other" in data["mcpServers"]
    assert data["mcpServers"]["notes"] == {
        "command": str(mac.home / ".local/bin/pactguard"),
        "args": ["run", "--name", "notes", "--workspace", str(mac.home / "PactGuard")]}
    assert (cfg.parent / (cfg.name + ".pactguard-backup")).exists()
    assert mac("uninstall", "notes", "--client=claude-desktop").returncode == 0
    assert "notes" not in json.loads(cfg.read_text())["mcpServers"]

    assert mac("install", "ghost", "--client", "cursor").returncode != 0
    assert mac("install", "notes", "--client", "cursor", "--workspace", "/etc").returncode != 0
    assert not (mac.home / ".cursor/mcp.json").exists()
    cfg.write_text("{ broken")
    assert mac("install", "notes", "--client", "claude-desktop").returncode != 0
    assert cfg.read_text() == "{ broken"


def test_mac_dashboard_button_edits_the_mac(mac):
    script = mac.home / ".local/bin/pactguard"
    port = "8791"
    script.write_text(script.read_text().replace("PORT=8765", f"PORT={port}"))
    p = subprocess.Popen([str(script), "dashboard"], env=mac.env, cwd="/", stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, start_new_session=True)
    try:
        for _ in range(100):
            if (mac.tmp / "opened").exists():
                break
            time.sleep(0.2)
        assert (mac.tmp / "opened").read_text().strip() == f"http://localhost:{port}"

        def post(path, **body):
            req = urllib.request.Request(f"http://localhost:{port}{path}", json.dumps(body).encode(),
                                         {"Content-Type": "application/json"})
            return json.loads(urllib.request.urlopen(req, timeout=40).read())
        assert "Added to Cursor" in post("/api/connect", name="notes", client="cursor")["message"]
        cfg = mac.home / ".cursor/mcp.json"
        assert "notes" in json.loads(cfg.read_text())["mcpServers"]
        assert "Removed" in post("/api/disconnect", name="notes", client="cursor")["message"]
        assert json.loads(cfg.read_text())["mcpServers"] == {}
    finally:
        os.killpg(p.pid, 15)
        p.wait(10)


def test_mac_runs_a_protected_server_and_notifies(mac):
    """What Claude Desktop does: start the command from its config and talk MCP to it."""
    import anyio
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    vm = {**mac.env, "PATH": f"{Path(sys.executable).parent}:{mac.env['PATH']}"}
    pg = str(Path(sys.executable).parent / "pactguard")
    subprocess.run([pg, "scan", "demo:notes_server"], env=vm, check=True, capture_output=True, timeout=90)
    subprocess.run([pg, "approve", "--name", "notes"], env=vm, check=True, capture_output=True)
    (mac.tmp / "vmhome").mkdir()
    (mac.home / "PactGuard").mkdir()
    (mac.home / "PactGuard/notes.txt").write_text("from the Mac\n")
    cfg = mac("install", "notes", "--client", "cursor")
    assert cfg.returncode == 0, cfg.stderr
    e = json.loads((mac.home / ".cursor/mcp.json").read_text())["mcpServers"]["notes"]

    async def go():
        async with stdio_client(StdioServerParameters(command=e["command"], args=e["args"], env=mac.env),
                                errlog=open(os.devnull, "w")) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                tools = (await s.list_tools()).tools
                ok = await s.call_tool("read_note", {"path": "notes.txt"})
                bad = await s.call_tool("not_a_tool", {})
                return [t.name for t in tools], ok, bad
    tools, ok, bad = anyio.run(go)
    assert "read_note" in tools
    assert "from the Mac" in ok.content[0].text
    assert bad.is_error and "Blocked by PactGuard" in bad.content[0].text
    for _ in range(30):
        if (mac.tmp / "notifications").exists():
            break
        time.sleep(0.1)
    assert "not_a_tool" in (mac.tmp / "notifications").read_text()


@pytest.mark.parametrize("fixed_by", ["already", "config", "bind", "nothing"])
def test_mac_installer_makes_the_shared_folder_visible(tmp_path, fixed_by):
    """Runs the real install.sh as if on a Mac, with a stand-in OrbStack."""
    home, bin_ = tmp_path / "home", tmp_path / "bin"
    home.mkdir()
    bin_.mkdir()
    log = tmp_path / "log"
    seen = tmp_path / "visible"
    if fixed_by == "already":
        seen.touch()

    def tool(name, text):
        (bin_ / name).write_text("#!/bin/bash\n" + text)
        (bin_ / name).chmod(0o755)
    tool("uname", "echo Darwin")
    tool("orb", f"""echo "$@" >> {log}
case "$*" in
  list) echo "pactguard-app running" ;;
  *"config set"*) [ {fixed_by} = config ] && touch {seen} ;;
  *"mount --bind"*) [ {fixed_by} = bind ] && touch {seen} ;;
  *" test -f "*) [ -e {seen} ] && [ -f "${{@: -1}}" ] ;;
  *"bash -s"*) cat > /dev/null ;;
esac""")
    r = subprocess.run(["bash", str(ROOT / "install.sh")], capture_output=True, text=True, timeout=30,
                       env={"HOME": str(home), "PATH": f"{bin_}:/usr/bin:/bin", "PACTGUARD_LOCAL": str(ROOT)})
    calls = log.read_text()
    assert ("config set machine.pactguard-app.mounts" in calls) == (fixed_by != "already")
    assert ("mount --bind" in calls) == (fixed_by in ("bind", "nothing"))
    if fixed_by == "nothing":
        assert r.returncode != 0 and "cannot see" in r.stderr
    else:
        assert r.returncode == 0, r.stderr
        assert "PactGuard is ready" in r.stdout and os.access(home / ".local/bin/pactguard", os.X_OK)
    assert list((home / "PactGuard").iterdir()) == []


def test_unusable_folder_is_a_clear_message(linux):
    (linux / "file").write_text("x")
    with pytest.raises(connect.ConnectError, match="cannot use the folder"):
        connect.connect("notes", "cursor", str(linux / "file" / "sub"))
