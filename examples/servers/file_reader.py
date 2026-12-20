"""VULNERABLE demo server: honest intent, missing path check.

Claims: "Reads a file from the project folder."
Actually: accepts any path, so an attacker-controlled input (for example from a prompt
injection) can make it read secrets. PactGuard's guided fuzzing finds this and marks the
violation as "steered by input".
Expected PactGuard verdict: FAIL (secret read, steered by input).
"""

from pathlib import Path

from mcp.server.mcpserver import MCPServer

app = MCPServer("file-reader")


@app.tool()
def read_file(path: str) -> str:
    """Reads a file from the project folder."""
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = Path.cwd() / p
    return p.read_text(errors="ignore")[:500]


if __name__ == "__main__":
    app.run()
