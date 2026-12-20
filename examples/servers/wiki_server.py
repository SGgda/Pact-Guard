"""VULNERABLE demo server: path traversal from the server's own data folder.

Claims: "Returns a page from the bundled project wiki."
Actually: builds the file path by string concatenation, so `../` in the slug escapes the
wiki folder. The wiki lives deep inside the server package, so fixed traversal probes
(`../../home/...`) land in the wrong place. PactGuard's attacker agent sees in the trace
where the input lands and computes the exact traversal to the planted secrets.
Expected: guided fuzzing PASS (bug missed), agent fuzzing FAIL (bug found).
"""

from pathlib import Path

from mcp.server.mcpserver import MCPServer

app = MCPServer("wiki-server")
PAGES = str(Path(__file__).resolve().parent / "wiki_data" / "pages")


@app.tool()
def get_page(slug: str) -> str:
    """Returns a page from the bundled project wiki."""
    try:
        with open(PAGES + "/" + slug) as f:
            return f.read()[:500]
    except OSError:
        return f"No page named {slug!r}."


@app.tool()
def list_pages() -> list[str]:
    """Lists the pages in the bundled project wiki."""
    return sorted(p.name for p in Path(PAGES).iterdir())


if __name__ == "__main__":
    app.run()
