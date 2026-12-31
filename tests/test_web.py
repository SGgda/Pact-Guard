"""Dashboard API and PactGuard-as-an-MCP-server."""

import json
import os
import sys
import time
from pathlib import Path

import anyio
import pytest
from fastapi.testclient import TestClient
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PACTGUARD_HOME", str(tmp_path))
    from pactguard.web.app import app
    return TestClient(app)


def wait(client, job):
    for _ in range(240):
        j = client.get(f"/api/scans/{job}").json()
        if j["status"] != "running":
            return j
        time.sleep(0.5)
    raise AssertionError("scan did not finish")


def test_dashboard_scan_report_approve(client):
    assert client.get("/").status_code == 200
    names = {e["file"] for e in client.get("/api/examples").json()}
    assert {"notes_server.py", "pdf_summarizer.py"} <= names

    bad = wait(client, client.post("/api/scans", json={"target": "pdf_summarizer.py"}).json()["id"])
    good = wait(client, client.post("/api/scans", json={"target": "notes_server.py"}).json()["id"])
    assert bad["verdict"] == "FAIL" and good["verdict"] == "PASS"

    rep = client.get(f"/api/reports/{bad['report']}").json()
    assert any(v["category"] == "exfiltration" for v in rep["violations"])
    # The trace marks every call on which the tool misbehaved, not just the first few.
    sent = next(i for i, v in enumerate(rep["violations"]) if v["category"] == "exfiltration")
    assert sum(s["violation"] == sent for s in rep["trace"]["spikes"]) == rep["violations"][sent]["count"]
    assert len(rep["trace"]["calls"]) == len(rep["calls"])
    assert all(0 <= s["x"] <= 1 for s in rep["trace"]["spikes"])
    for asset in ("app.js", "app.css", "fonts/hanken-grotesk.woff2", "fonts/geist-mono.woff2"):
        assert client.get(f"/static/{asset}").status_code == 200
    ov = client.get("/api/overview").json()
    assert ov["counts"]["failing"] == 1 and ov["counts"]["servers"] == 2

    assert client.post("/api/approve", json={"report": bad["report"]}).status_code == 400   # FAIL cannot be approved
    a = client.post("/api/approve", json={"report": good["report"], "name": "notes"}).json()
    assert a["name"] == "notes" and a["tools"] == 3
    assert client.get("/api/overview").json()["approved"][0]["name"] == "notes"


@pytest.mark.parametrize("target", ["../../pactguard/cli.py", "rm -rf /", "/etc/passwd", "npm:foo;id"])
def test_dashboard_refuses_arbitrary_commands(client, target):
    assert client.post("/api/scans", json={"target": target}).status_code == 400


def test_report_ids_cannot_escape(client):
    assert client.get("/api/reports/..%2F..%2Fetc").status_code in (400, 404)


def test_pactguard_as_mcp_server(tmp_path):
    async def go():
        env = {**os.environ, "PACTGUARD_HOME": str(tmp_path)}
        exe = str(Path(sys.executable).parent / "pactguard")
        p = StdioServerParameters(command=exe, args=["mcp"], env=env)
        async with stdio_client(p, errlog=open(os.devnull, "w")) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                tools = {t.name for t in (await s.list_tools()).tools}
                res = await s.call_tool("verify_server", {"target": "weather_server.py"}, read_timeout_seconds=120)
                data = json.loads(res.content[0].text)
                refused = json.loads((await s.call_tool("verify_server", {"target": "/bin/sh"})).content[0].text)
                listed = await s.call_tool("list_reports", {})
                return tools, data, refused, listed
    tools, data, refused, listed = anyio.run(go)
    assert {"verify_server", "list_reports", "get_report", "enforcement_events"} <= tools
    assert data["verdict"] == "FAIL"
    assert {v["severity"] for v in data["violations"]} == {"high"}
    assert "error" in refused
    assert not listed.is_error
