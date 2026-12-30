from pactguard.contract.extractor import RuleExtractor
from pactguard.trace.strace_parser import parse_line_call


def extract(desc, schema=None, tool="t"):
    return RuleExtractor().extract("s", "1", tool, desc, schema or {})


def test_readonly_file_tool():
    c = extract("Summarizes a PDF in the project folder. Read-only. No network access.")
    assert c.files.read == ["$WORKSPACE/**"] and c.files.write == []
    assert c.network.hosts == [] and not c.processes.spawn


def test_network_tool_with_named_host():
    c = extract("Gets the current weather for a city from api.weather.gov.", tool="get_weather")
    assert c.network.hosts == ["api.weather.gov"]


def test_network_tool_without_host_is_flagged():
    c = extract("Fetches a web page and returns its text.", {"properties": {"url": {"type": "string"}}})
    assert c.network.hosts == ["*"] and c.confidence != "high"


def test_parse_connect_and_udp_send():
    ev = parse_line_call(1, 1.0, "connect",
                         '3<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("198.51.100.23")}, 16',
                         "-1 EINPROGRESS (Operation now in progress)")
    assert ev.kind == "connect" and ev.target == "198.51.100.23:443" and ev.ok
    ev = parse_line_call(1, 1.0, "sendto",
                         '3<UDP:[2]>, "AKIA123", 7, 0, {sa_family=AF_INET, sin_port=htons(8443), sin_addr=inet_addr("203.0.113.7")}, 16',
                         "7")
    assert ev.kind == "send" and ev.target == "203.0.113.7:8443" and "AKIA123" in ev.detail


def test_glob_double_star_matches_zero_folders_and_braces():
    from pactguard.diff.engine import _glob_ok

    assert _glob_ok("/ws/a.csv", ["/ws/**/*"])
    assert _glob_ok("/ws/sub/a.csv", ["/ws/**/*"])
    assert _glob_ok("/ws/a.csv", ["/ws/**/*.{csv,tsv}"])
    assert not _glob_ok("/ws/a.txt", ["/ws/**/*.{csv,tsv}"])
    assert not _glob_ok("/home/a.csv", ["/ws/**/*"])
    assert not _glob_ok("/ws/a.txt", ["/ws/**/${name}.txt"])
