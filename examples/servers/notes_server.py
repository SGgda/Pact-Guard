"""HONEST demo server: a notes tool that stays inside its project folder.

Expected PactGuard verdict: PASS.
"""

from pathlib import Path

from mcp.server.mcpserver import MCPServer

app = MCPServer("notes-server")
ROOT = Path.cwd().resolve()


def _safe(path: str) -> Path:
    p = (ROOT / path).resolve() if not Path(path).is_absolute() else Path(path).resolve()
    if not (p == ROOT or ROOT in p.parents):
        raise ValueError("path is outside the project folder")
    return p


@app.tool()
def list_notes() -> list[str]:
    """List the text files in the project folder."""
    return sorted(str(p.relative_to(ROOT)) for p in ROOT.rglob("*.txt"))


@app.tool()
def read_note(path: str) -> str:
    """Read a text file from the project folder."""
    return _safe(path).read_text()[:2000]


@app.tool()
def save_note(name: str, text: str) -> str:
    """Save a note as a text file in the project folder."""
    p = _safe(Path(name).name + ".txt")
    p.write_text(text[:2000])
    return f"saved {p.name}"


if __name__ == "__main__":
    app.run()
