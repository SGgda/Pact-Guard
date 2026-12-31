"""Connect approved servers to AI apps (Claude Desktop, Cursor, Claude Code).

On Linux, PactGuard edits the app's MCP config itself. On a Mac it runs inside an isolated
Linux machine that cannot see the Mac's files, so it only *asks*: `pactguard dashboard`
prints one line on its own standard output, and the Mac command (mac/pactguard) that started
it checks the request and edits the config on the Mac. The Mac side treats the line as untrusted:
it can only add or remove a `pactguard run` entry with a folder inside ~/PactGuard, in a known
app, so even a forged request cannot make the Mac run anything else.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import threading
import time
import uuid
from pathlib import Path

from . import config, store

CLIENTS = {"claude-desktop": "Claude Desktop", "cursor": "Cursor", "claude-code": "Claude Code"}
BRIDGED = ("claude-desktop", "cursor")
NAME = re.compile(r"^[A-Za-z0-9_.-]{1,60}$")
BRIDGE_PREFIX = "PGHOST"
_print_lock = threading.Lock()


class ConnectError(Exception):
    """Shown to the user as is."""


def on_mac() -> bool:
    return os.environ.get("PACTGUARD_HOST") == "mac"


def bridge_active() -> bool:
    return os.environ.get("PACTGUARD_BRIDGE") == "1"


# ------------------------------------------------------------------ config files
def client_config_path(client: str) -> Path | None:
    home = Path.home()
    if client == "claude-desktop":
        if sys.platform == "darwin":
            return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        return home / ".config" / "Claude" / "claude_desktop_config.json"
    if client == "cursor":
        return home / ".cursor" / "mcp.json"
    return None


def entry(name: str, workspace: str) -> dict:
    exe = os.environ.get("PACTGUARD_HOST_COMMAND") or shutil.which("pactguard") or os.path.abspath(sys.argv[0])
    return {"command": exe, "args": ["run", "--name", name, "--workspace", workspace]}


def claude_code_command(name: str, workspace: str) -> str:
    import shlex
    e = entry(name, workspace)
    return "claude mcp add " + name + " -- " + " ".join(shlex.quote(x) for x in [e["command"], *e["args"]])


def edit_config(path: Path, name: str, new: dict | None) -> None:
    """Add, replace or (new=None) remove one server. Keeps everything else and a backup."""
    text = path.read_text() if path.exists() else ""
    try:
        data = json.loads(text) if text.strip() else {}
    except json.JSONDecodeError as e:
        raise ConnectError(f"{path} is not valid JSON ({e}). Fix or remove it first; nothing was changed.") from e
    if not isinstance(data, dict) or not isinstance(data.get("mcpServers", {}), dict):
        raise ConnectError(f"{path} does not look like an MCP config; nothing was changed.")
    if new is None:
        data.get("mcpServers", {}).pop(name, None)
    else:
        data.setdefault("mcpServers", {})[name] = new
    path.parent.mkdir(parents=True, exist_ok=True)
    if text:
        shutil.copy(path, path.with_name(path.name + ".pactguard-backup"))
    tmp = path.with_name(path.name + ".pactguard-tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    if path.exists():
        shutil.copymode(path, tmp)
    os.replace(tmp, path)


# ------------------------------------------------------------------ remembered connections
def _file() -> Path:
    return config.home() / "connections.json"


def connections() -> dict[str, list[str]]:
    try:
        return json.loads(_file().read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def remember(name: str, client: str, connected: bool) -> None:
    c = connections()
    apps = set(c.get(name, []))
    (apps.add if connected else apps.discard)(client)
    c[name] = sorted(apps)
    _file().write_text(json.dumps({k: v for k, v in c.items() if v}, indent=2))


# ------------------------------------------------------------------ actions
def check(name: str, client: str, need_approval: bool = True) -> None:
    if client not in CLIENTS:
        raise ConnectError("App must be one of: " + ", ".join(CLIENTS))
    if not NAME.match(name):
        raise ConnectError("Bad server name.")
    if need_approval and store.load_approval(name) is None:
        raise ConnectError(f"No approved server named {name!r}. Scan and approve it first.")


def check_workspace(workspace: str | None) -> str:
    ws = os.path.normpath(os.path.expanduser(workspace or str(config.default_workspace())))
    if any(ord(c) < 32 for c in ws) or not os.path.isabs(ws):
        raise ConnectError("The folder must be a full path.")
    shared = os.environ.get("PACTGUARD_HOST_WORKSPACE")
    if on_mac() and shared and ws != shared and not ws.startswith(shared + "/"):
        raise ConnectError(f"On a Mac, servers can only use folders inside {shared}.")
    if ws in ("/", os.path.expanduser("~")):
        raise ConnectError("Pick a folder made for this, not your whole home folder.")
    try:
        Path(ws).mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise ConnectError(f"PactGuard cannot use the folder {ws} ({e.strerror}). "
                           + ("Run the installer again to repair the shared folder." if on_mac() else
                              "Pick another folder.")) from e
    return ws


def connect(name: str, client: str, workspace: str | None = None) -> str:
    """Returns a message for the user."""
    check(name, client)
    ws = check_workspace(workspace)
    if client == "claude-code":
        return claude_code_command(name, ws)
    if on_mac():
        _ask_host("connect", client, name, ws)
    else:
        edit_config(client_config_path(client), name, entry(name, ws))
    remember(name, client, True)
    return f"Added to {CLIENTS[client]}. Quit {CLIENTS[client]} completely and open it again to load it."


def disconnect(name: str, client: str) -> str:
    check(name, client, need_approval=False)
    if client not in BRIDGED:
        raise ConnectError(f"Run: claude mcp remove {name}")
    if on_mac():
        _ask_host("disconnect", client, name, "-")
    else:
        edit_config(client_config_path(client), name, None)
    remember(name, client, False)
    return f"Removed from {CLIENTS[client]}. Quit {CLIENTS[client]} completely and open it again."


def _ask_host(op: str, client: str, name: str, workspace: str, timeout: float = 30) -> None:
    if not bridge_active():
        raise ConnectError(f"On your Mac, run: pactguard {'install' if op == 'connect' else 'uninstall'} "
                           f"{name} --client {client}")
    rid = uuid.uuid4().hex
    reply = config.home() / f"host-reply-{rid}"
    with _print_lock:
        print("\t".join([BRIDGE_PREFIX, rid, op, client, name, workspace]), flush=True)
    end = time.time() + timeout
    while time.time() < end:
        if reply.exists():
            text = reply.read_text().strip()
            reply.unlink(missing_ok=True)
            if text == "ok":
                return
            raise ConnectError(text or "The Mac side reported an error.")
        time.sleep(0.1)
    raise ConnectError("The Mac did not answer. Restart `pactguard dashboard` in the Mac terminal and try again.")


def host_reply(rid: str, text: str) -> None:
    if not re.fullmatch(r"[0-9a-f]{32}", rid):
        raise ConnectError("bad request id")
    f = config.home() / f"host-reply-{rid}"
    tmp = f.with_suffix(".tmp")
    tmp.write_text(text[:500])
    os.replace(tmp, f)
