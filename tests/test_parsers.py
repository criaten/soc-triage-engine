"""Parsers must extract the right fields and never crash on garbage."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_triage.parsers import (  # noqa: E402
    detect_format,
    load_events,
    parse_auth_line,
    parse_jsonl_line,
    parse_web_line,
)

AUTH_FAIL = (
    "Dec 24 02:17:03 bastion sshd[2291]: Failed password for invalid user admin "
    "from 203.0.113.45 port 51234 ssh2"
)
AUTH_OK = (
    "Dec 24 13:10:15 bastion sshd[3310]: Accepted password for backup "
    "from 192.0.2.77 port 44012 ssh2"
)
WEB = (
    '192.0.2.201 - - [24/Dec/2026:13:44:00 +0200] "GET '
    '/product.php?id=1%20UNION%20SELECT%20username%20FROM%20users HTTP/1.1" '
    '500 812 "-" "sqlmap/1.7.2"'
)


def test_parse_auth_failure():
    ev = parse_auth_line(AUTH_FAIL, year=2026)
    assert ev is not None
    assert ev.action == "auth_fail"
    assert ev.src_ip == "203.0.113.45"
    assert ev.user == "admin"
    assert ev.ts.year == 2026 and ev.ts.month == 12 and ev.ts.day == 24
    assert ev.ts.hour == 2


def test_parse_auth_success():
    ev = parse_auth_line(AUTH_OK, year=2026)
    assert ev is not None
    assert ev.action == "auth_ok"
    assert ev.user == "backup"
    assert ev.src_ip == "192.0.2.77"


def test_parse_auth_rejects_unrelated_lines():
    assert parse_auth_line("Dec 24 00:10:09 web01 CRON[13873]: (root) CMD (sa1 1 1)", 2026) is None
    assert parse_auth_line("not a log line at all", 2026) is None
    assert parse_auth_line("", 2026) is None


def test_parse_web_line():
    ev = parse_web_line(WEB)
    assert ev is not None
    assert ev.src_ip == "192.0.2.201"
    assert ev.status == 500
    assert ev.method == "GET"
    assert ev.path == "/product.php"
    assert ev.user_agent == "sqlmap/1.7.2"
    assert ev.extra["query"].startswith("id=1%20UNION")


def test_parse_web_rejects_garbage():
    assert parse_web_line("203.0.113.9 - - [bogus] \"GET / HTTP/1.1\" 200 12") is None


def test_parse_jsonl():
    ev = parse_jsonl_line(
        '{"ts":"2026-12-24T02:17:03","source":"auth","src_ip":"203.0.113.45",'
        '"user":"admin","action":"auth_fail","custom":"kept"}'
    )
    assert ev is not None
    assert ev.action == "auth_fail"
    assert ev.extra["custom"] == "kept"


def test_parse_jsonl_rejects_bad_json():
    assert parse_jsonl_line("{not json}") is None
    assert parse_jsonl_line('{"no_ts": true}') is None


def test_detect_format(tmp_path):
    a = tmp_path / "auth.log"
    w = tmp_path / "access.log"
    j = tmp_path / "events.jsonl"
    a.write_text(AUTH_FAIL + "\n")
    w.write_text(WEB + "\n")
    j.write_text('{"ts":"2026-12-24T02:00:00"}\n')
    assert detect_format(a) == "auth"
    assert detect_format(w) == "web"
    assert detect_format(j) == "jsonl"


def test_load_events_counts_rejections(tmp_path):
    f = tmp_path / "auth.log"
    f.write_text(AUTH_FAIL + "\n" + "garbage line\n" + AUTH_OK + "\n")
    events, stats = load_events([f], year=2026)
    assert len(events) == 2
    assert stats["lines"] == 3
    assert stats["rejected"] == 1
    assert events[0].ts <= events[1].ts
