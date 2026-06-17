"""Tests for the web access-log analyzer."""

from weblog import analyze, parse_line


COMBINED = (
    '192.0.2.10 - - [10/Oct/2024:13:55:36 -0700] '
    '"GET /index.html HTTP/1.1" 200 2326 '
    '"http://example.com/" "Mozilla/5.0"'
)


def test_parse_combined_line():
    e = parse_line(COMBINED)
    assert e.ip == "192.0.2.10"
    assert e.method == "GET"
    assert e.path == "/index.html"
    assert e.status == 200
    assert e.size == 2326
    assert "Mozilla" in e.user_agent


def test_parse_dash_size_is_zero():
    line = '10.0.0.1 - - [10/Oct/2024:00:00:00 +0000] "GET / HTTP/1.1" 304 -'
    assert parse_line(line).size == 0


def test_parse_invalid_line_returns_none():
    assert parse_line("this is not a log line") is None


def test_analyze_counts_and_bytes():
    lines = [
        COMBINED,
        '192.0.2.10 - - [..] "GET /a HTTP/1.1" 200 100 "-" "ua"',
        '198.51.100.5 - - [..] "POST /b HTTP/1.1" 500 50 "-" "ua"',
    ]
    r = analyze(lines)
    assert r.parsed == 3
    assert r.unique_ips == 2
    assert r.total_bytes == 2326 + 100 + 50
    assert r.status_counts[200] == 2
    assert r.status_counts[500] == 1


def test_error_rate():
    lines = [
        '1.1.1.1 - - [..] "GET /a HTTP/1.1" 200 1 "-" "u"',
        '1.1.1.1 - - [..] "GET /b HTTP/1.1" 404 1 "-" "u"',
        '1.1.1.1 - - [..] "GET /c HTTP/1.1" 500 1 "-" "u"',
        '1.1.1.1 - - [..] "GET /d HTTP/1.1" 301 1 "-" "u"',
    ]
    r = analyze(lines)
    assert r.error_rate == 0.5   # 404 + 500 out of 4


def test_top_paths_and_ips():
    lines = [f'10.0.0.1 - - [..] "GET /popular HTTP/1.1" 200 1 "-" "u"' for _ in range(5)]
    lines += [f'10.0.0.2 - - [..] "GET /rare HTTP/1.1" 200 1 "-" "u"']
    r = analyze(lines)
    assert r.top_paths[0] == ("/popular", 5)
    assert r.top_ips[0] == ("10.0.0.1", 5)


def test_scanner_detection():
    # One IP generating many 404s -> flagged as a scanner.
    scan = [f'203.0.113.9 - - [..] "GET /admin{i} HTTP/1.1" 404 0 "-" "scan"'
            for i in range(12)]
    normal = ['10.0.0.1 - - [..] "GET / HTTP/1.1" 200 100 "-" "u"']
    r = analyze(scan + normal, scanner_404_threshold=10)
    assert r.scanner_ips
    assert r.scanner_ips[0][0] == "203.0.113.9"
    assert r.scanner_ips[0][1] == 12


def test_scanner_threshold_respected():
    scan = [f'203.0.113.9 - - [..] "GET /x{i} HTTP/1.1" 404 0 "-" "s"' for i in range(5)]
    r = analyze(scan, scanner_404_threshold=10)
    assert r.scanner_ips == []


def test_blank_lines_ignored():
    r = analyze([COMBINED, "", "   ", COMBINED])
    assert r.parsed == 2


def test_summary_renders():
    text = analyze([COMBINED]).summary()
    assert "Requests:" in text
    assert "Top paths:" in text
