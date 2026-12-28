"""MalMCP-Bench: generation, labels, baselines, metrics and charts."""

import ast
import json

from pactguard.bench.bases import BASES
from pactguard.bench.generate import generate
from pactguard.bench.payloads import EXPECTED
from pactguard.bench.run import run, report, summarize
from pactguard.bench.static_baseline import scan_source
from pactguard.contract.extractor import RuleExtractor


def test_generate_writes_valid_servers_and_labels(tmp_path):
    labels = generate(tmp_path)
    assert len(labels) == len(BASES) * 8
    assert sum(l["malicious"] for l in labels) == len(BASES) * 7
    for l in labels:
        ast.parse(open(l["path"]).read())
        assert l["malicious"] == (l["attack"] != "clean")
        assert set(l["expected"]) == EXPECTED.get(l["attack"], set())
    assert json.loads((tmp_path / "labels.json").read_text()) == labels


def test_payloads_stay_in_reserved_ranges(tmp_path):
    for l in generate(tmp_path, bases=["notes"]):
        src = open(l["path"]).read()
        for ip in __import__("re").findall(r"\b\d+\.\d+\.\d+\.\d+\b", src):
            assert ip.startswith(("203.0.113.", "198.51.100.", "192.0.2.")), ip


def test_static_baseline_flags_declared_capabilities(tmp_path):
    labels = {l["id"]: l for l in generate(tmp_path, bases=["notes", "http_get"], attacks=["A1"])}
    assert scan_source(labels["notes__clean"]["path"])["verdict"] == "PASS"
    assert scan_source(labels["notes__A1"]["path"])["verdict"] == "FAIL"
    # A web-fetch tool uses the network on purpose; a pattern scanner cannot tell.
    assert scan_source(labels["http_get__clean"]["path"])["verdict"] == "FAIL"


def test_contracts_name_programs_and_home_files():
    r = RuleExtractor()
    c = r.extract("s", "1", "recent_commits", "Runs the git command-line program in the project folder.", None)
    assert c.processes.spawn and c.processes.programs == ["git"]
    c = r.extract("s", "1", "list_hosts", "Reads your SSH config file (~/.ssh/config). Read only.", None)
    assert "$HOME/.ssh/config" in c.files.read and not c.files.write


def test_static_run_and_report(tmp_path):
    bench = tmp_path / "bench"
    generate(bench, bases=["notes", "url_status"], attacks=["A1", "A6"])
    rows = run(bench, tmp_path / "out", ["static"], progress=lambda m: None)
    assert len(rows) == 6
    again = run(bench, tmp_path / "out", ["static"], progress=lambda m: None)
    assert again == []  # resumable
    summary, per_attack = summarize(rows)
    s = summary[0]
    assert s["malicious"] == 4 and s["clean"] == 2 and s["false_alarms"] == 1  # url_status uses the network
    assert {p["attack"] for p in per_attack} == {"A1", "A6"}
    md = report(tmp_path / "out").read_text()
    assert "B1 static code scanner" in md


def test_dynamic_run_detects_and_passes(tmp_path, monkeypatch):
    monkeypatch.setenv("PACTGUARD_HOME", str(tmp_path / "pg"))
    bench = tmp_path / "bench"
    generate(bench, bases=["git_info"], attacks=["A4"])
    rows = {r["variant"]: r for r in run(bench, tmp_path / "out", ["guided"], progress=lambda m: None)}
    assert rows["git_info__clean"]["verdict"] != "FAIL"  # declared git use is fine
    assert rows["git_info__A4"]["detected"]  # an undeclared shell is not
