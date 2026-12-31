"""Start an npm/PyPI server from its downloaded copy, without npx or uvx.

npx and uvx need write access to their cache and permission to start programs. Under
enforcement PactGuard therefore only uses them to download, then finds the server's own
program and starts it directly, with the package folder readable but not writable.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Package:
    command: list[str]      # what to start instead of npx/uvx
    folder: str             # the installed package and its dependencies
    programs: list[str]     # programs in it that must be startable (its Python)


class PackageError(Exception):
    pass


def _split(command: list[str]) -> tuple[str, list[str]]:
    i = next((i for i, a in enumerate(command) if i and not a.startswith("-")), None)
    if i is None:
        raise PackageError("no package name in the command")
    return command[i], command[i + 1:]


def _out(cmd: list[str], env: dict, cwd: str) -> str:
    r = subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    if r.returncode != 0:
        raise PackageError((r.stderr or r.stdout).strip()[-300:])
    return r.stdout.strip().splitlines()[-1]


def resolve(command: list[str], env: dict, cwd: str) -> Package:
    """env must point npx/uvx at a cache that already holds the package."""
    spec, args = _split(command)
    if os.path.basename(command[0]) == "npx":
        return _npm(spec, args, {**env, "npm_config_offline": "true"}, cwd)
    return _pypi(spec, args, {**env, "UV_OFFLINE": "1"}, cwd)


def _npm(spec: str, args: list[str], env: dict, cwd: str) -> Package:
    name = re.match(r"^(@[^/@]+/)?[^@]+", spec).group(0)
    paths = _out(["npm", "exec", "--yes", f"--package={spec}", "--", "node", "-p", "process.env.PATH"], env, cwd)
    for p in paths.split(os.pathsep):
        pkg = Path(p).parent / name / "package.json"
        if p.endswith("node_modules/.bin") and pkg.exists():
            break
    else:
        raise PackageError(f"{name} is not in the package cache")
    meta = json.loads(pkg.read_text())
    bins = meta.get("bin") or {}
    if isinstance(bins, str):
        bins = {name.split("/")[-1]: bins}
    short = name.split("/")[-1]
    rel = bins.get(short) or (next(iter(bins.values())) if len(set(bins.values())) == 1 else None)
    if not rel:
        raise PackageError(f"{name} has no single program to start")
    script = (pkg.parent / rel).resolve()
    folder = str(pkg.parents[len(Path(name).parts)].resolve())  # .../node_modules
    with open(script, "rb") as f:
        first = f.readline()
    if not first.startswith(b"#!") or b"node" in first:
        return Package([os.path.realpath(shutil.which("node") or "node"), str(script), *args], folder, [])
    return Package([str(script), *args], folder, [str(script)])


def _pypi(spec: str, args: list[str], env: dict, cwd: str) -> Package:
    name = re.match(r"^[A-Za-z0-9_.-]+", spec).group(0)
    prefix = Path(_out(["uvx", "--from", spec, "python", "-c", "import sys; print(sys.prefix)"], env, cwd))
    python, script = prefix / "bin" / "python", prefix / "bin" / name
    if not script.exists():
        raise PackageError(f"{name} has no program called {name}")
    base = _out([str(python), "-c", "import sys; print(sys.base_prefix)"], env, cwd)
    return Package([str(python), str(script), *args], str(prefix.resolve()),
                   [str(python), os.path.realpath(python), base] if not base.startswith("/usr")
                   else [str(python), os.path.realpath(python)])
