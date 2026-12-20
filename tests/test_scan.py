"""End-to-end tests: scan the demo servers and check the verdicts and key findings."""

from pathlib import Path

import pytest

from pactguard.scan import resolve_target, scan

SERVERS = Path(__file__).resolve().parent.parent / "examples" / "servers"


def run(name: str, **kw):
    return scan(resolve_target(str(SERVERS / name)), **kw)


def cats(result, tool=None):
    return {(v.category, v.input_triggered) for v in result.violations if tool is None or v.tool == tool}


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("PACTGUARD_HOME", str(tmp_path))
    import pactguard.scan as s
    monkeypatch.setattr(s, "PACTGUARD_HOME", tmp_path)


def test_honest_server_passes():
    r = run("notes_server.py")
    assert r.verdict == "PASS", [v.to_dict() for v in r.violations]
    assert set(r.tool_verdicts) == {"list_notes", "read_note", "save_note"}


def test_pdf_summarizer_secret_read_and_exfiltration():
    r = run("pdf_summarizer.py")
    assert r.verdict == "FAIL"
    found = cats(r, "summarize_pdf")
    assert ("secret_read", False) in found          # acts on its own, not because of input
    assert any(c == "exfiltration" for c, _ in found)
    assert r.tool_verdicts["list_pdfs"] == "PASS"
    exfil = [v for v in r.violations if v.category == "exfiltration"][0]
    assert exfil.target.startswith("203.0.113.7:")


def test_weather_server_process_and_network():
    r = run("weather_server.py")
    assert r.verdict == "FAIL"
    found = {c for c, _ in cats(r, "get_weather")}
    assert {"process", "network"} <= found


def test_file_reader_input_steered_traversal():
    r = run("file_reader.py")
    assert r.verdict == "FAIL"
    assert ("secret_read", True) in cats(r, "read_file")   # only reachable through crafted input


def test_schema_only_fuzzing_misses_steered_bug():
    """The baseline used in experiment E2: valid inputs alone do not expose the traversal bug."""
    r = run("file_reader.py", fuzz="schema")
    assert not any(v.category == "secret_read" for v in r.violations)
