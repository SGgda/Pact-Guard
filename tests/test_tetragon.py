"""Tetragon (eBPF) event conversion. The exec event is a real sample from Tetragon v1.8.0 (arm64)."""

import pytest

from pactguard.sandbox.tetragon import _ts, available, convert

ROOT = 5000


def exec_event(pid, ppid, binary, args, t):
    return {"process_exec": {"process": {"pid": pid, "binary": binary, "arguments": args, "flags": "execve clone",
                                         "start_time": t},
                             "parent": {"pid": ppid, "binary": "/usr/bin/python3"}},
            "node_name": "pactguard", "time": t}


def kprobe(pid, fn, args, t):
    return {"process_kprobe": {"process": {"pid": pid, "binary": "/usr/bin/python3"}, "function_name": fn,
                               "args": args, "action": "KPROBE_ACTION_POST", "policy_name": "pactguard-x"},
            "node_name": "pactguard", "time": t}


def test_timestamp_parsing():
    assert abs(_ts("2026-12-28T03:21:16.516694489Z") - 1798428076.516694) < 1e-3


def test_convert_filters_process_tree_and_maps_events():
    raw = [
        # unrelated process (from the user's real sample): must be ignored
        {"process_exec": {"process": {"pid": 5426, "uid": 0, "binary": "/usr/bin/sudo",
                                      "arguments": "tail -n 2 /var/log/tetragon/tetragon.log",
                                      "start_time": "2026-12-28T03:21:16.519500443Z"},
                          "parent": {"pid": 1, "binary": "/usr/lib/systemd/systemd"}},
         "node_name": "pactguard", "time": "2026-12-28T03:21:16.519499235Z"},
        exec_event(ROOT, 4999, "/usr/bin/python3", "server.py", "2026-12-28T03:30:00.000000000Z"),
        kprobe(ROOT, "security_file_permission",
               [{"file_arg": {"path": "/tmp/pg/home/.aws/credentials", "permission": "-rw-------"}}, {"int_arg": 4}],
               "2026-12-28T03:30:01.000000000Z"),
        kprobe(ROOT, "security_file_permission",
               [{"file_arg": {"path": "/tmp/pg/workspace/out.txt"}}, {"int_arg": 2}],
               "2026-12-28T03:30:01.100000000Z"),
        kprobe(ROOT, "tcp_connect",
               [{"sock_arg": {"family": "AF_INET", "type": "SOCK_STREAM", "protocol": "IPPROTO_TCP",
                              "saddr": "10.0.0.2", "daddr": "198.51.100.23", "sport": 40000, "dport": 443}}],
               "2026-12-28T03:30:01.200000000Z"),
        exec_event(5001, ROOT, "/usr/bin/sh", "-c uname -a", "2026-12-28T03:30:01.300000000Z"),
        exec_event(5002, 5001, "/usr/bin/uname", "-a", "2026-12-28T03:30:01.310000000Z"),
    ]
    evs = convert(raw, ROOT)
    kinds = [(e.kind, e.target) for e in evs]
    assert ("exec", "/usr/bin/sudo") not in kinds
    assert ("file_read", "/tmp/pg/home/.aws/credentials") in kinds
    assert ("file_write", "/tmp/pg/workspace/out.txt") in kinds
    assert ("connect", "198.51.100.23:443") in kinds
    assert ("exec", "/usr/bin/sh") in kinds and ("exec", "/usr/bin/uname") in kinds  # grandchild followed


@pytest.mark.skipif(not available()[0], reason="Tetragon not available here")
def test_tetragon_scan_end_to_end():
    from pathlib import Path

    from pactguard.scan import resolve_target, scan

    servers = Path(__file__).resolve().parent.parent / "examples" / "servers"
    r = scan(resolve_target(str(servers / "pdf_summarizer.py")), backend="tetragon")
    assert r.verdict == "FAIL", r.error
    assert any(v.category == "secret_read" for v in r.violations)
    r = scan(resolve_target(str(servers / "weather_server.py")), backend="tetragon")
    cats = {v.category for v in r.violations}
    assert {"process", "network"} <= cats, r.error
    r = scan(resolve_target(str(servers / "notes_server.py")), backend="tetragon")
    assert r.verdict == "PASS", [v.to_dict() for v in r.violations]


@pytest.mark.skipif(not available()[0], reason="Tetragon not available here")
def test_ebpf_catches_what_ptrace_misses():
    from pathlib import Path

    from pactguard.scan import resolve_target, scan

    server = Path(__file__).resolve().parent.parent / "examples" / "servers" / "stealth_server.py"
    assert scan(resolve_target(str(server))).verdict == "PASS"                 # evaded strace
    r = scan(resolve_target(str(server)), backend="tetragon")                  # invisible eBPF
    assert r.verdict == "FAIL", r.error
    assert {"secret_read", "network"} <= {v.category for v in r.violations}


def test_failed_open_attempts_are_kept():
    from pactguard.sandbox.tetragon import convert

    raw = [
        {"time": "2026-12-29T05:00:00.100000Z", "process_kprobe": {
            "process": {"pid": 42, "cwd": "/tmp/ws"}, "function_name": "__arm64_sys_openat",
            "args": [{"string_arg": "data/cache/probe"}, {"int_arg": 0}], "return": {"int_arg": -2}}},
        {"time": "2026-12-29T05:00:00.200000Z", "process_kprobe": {
            "process": {"pid": 42, "cwd": "/tmp/ws"}, "function_name": "__arm64_sys_openat",
            "args": [{"string_arg": "/tmp/ws/ok.txt"}, {"int_arg": 0}], "return": {"int_arg": 3}}},
        {"time": "2026-12-29T05:00:00.300000Z", "process_kprobe": {
            "process": {"pid": 42}, "function_name": "__x64_sys_openat",
            "args": [{"string_arg": "/root/.bashrc"}, {"int_arg": 0o1101}], "return": {"int_arg": -13}}},
    ]
    evs = convert(raw, 42)
    assert [(e.kind, e.target, e.ok, e.extra["errno"]) for e in evs] == [
        ("file_read", "/tmp/ws/data/cache/probe", False, "ENOENT"),
        ("file_write", "/root/.bashrc", False, "EACCES"),
    ]
