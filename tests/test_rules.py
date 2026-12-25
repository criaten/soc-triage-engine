"""Each rule fires when it should and stays quiet when it should not."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_triage.models import Event  # noqa: E402
from soc_triage.rules import (  # noqa: E402
    RuleConfig,
    rule_credential_stuffing,
    rule_new_source_for_user,
    rule_off_hours_success,
    rule_scanner_signature,
    rule_ssh_bruteforce,
    rule_success_after_failure,
    rule_web_exploit_attempt,
    rule_web_vulnerability_scan,
)

T0 = datetime(2026, 12, 24, 2, 0, 0)


def fail(ip, user, seconds, host="bastion"):
    return Event(ts=T0 + timedelta(seconds=seconds), source="auth", raw=f"fail {ip} {user}",
                 src_ip=ip, user=user, action="auth_fail", asset=host)


def ok(ip, user, seconds, host="bastion"):
    return Event(ts=T0 + timedelta(seconds=seconds), source="auth", raw=f"ok {ip} {user}",
                 src_ip=ip, user=user, action="auth_ok", asset=host)


def req(ip, path, seconds, status=200, ua="Mozilla/5.0"):
    return Event(ts=T0 + timedelta(seconds=seconds), source="web", raw=f"{ip} {path}",
                 src_ip=ip, action="http_request", status=status, path=path, user_agent=ua)


def test_brute_force_fires_above_threshold():
    events = [fail("1.2.3.4", "root", 10 * i) for i in range(9)]
    findings = rule_ssh_bruteforce(events, RuleConfig())
    assert len(findings) == 1
    assert findings[0].technique == "T1110.001"
    assert findings[0].entity == "1.2.3.4"
    assert findings[0].severity == "high"


def test_brute_force_quiet_below_threshold():
    events = [fail("1.2.3.4", "root", 10 * i) for i in range(7)]
    assert rule_ssh_bruteforce(events, RuleConfig()) == []


def test_brute_force_quiet_when_spread_out():
    events = [fail("1.2.3.4", "root", 600 * i) for i in range(20)]
    assert rule_ssh_bruteforce(events, RuleConfig()) == []


def test_credential_stuffing_requires_many_users():
    events = [fail("1.2.3.4", f"user{i}", 5 * i) for i in range(12)]
    findings = rule_credential_stuffing(events, RuleConfig())
    assert len(findings) == 1
    assert findings[0].technique == "T1110.004"


def test_success_after_failure_is_critical():
    events = [fail("1.2.3.4", "backup", 20 * i) for i in range(5)]
    events.append(ok("1.2.3.4", "backup", 120))
    findings = rule_success_after_failure(events, RuleConfig())
    assert len(findings) == 1
    assert findings[0].technique == "T1078"
    assert findings[0].severity == "critical"


def test_web_scan_detects_enumeration():
    events = [req("5.6.7.8", f"/p{i}.php", i, status=404) for i in range(30)]
    findings = rule_web_vulnerability_scan(events, RuleConfig())
    assert len(findings) == 1
    assert findings[0].technique == "T1595.002"


def test_web_scan_ignores_normal_traffic():
    events = [req("5.6.7.8", "/", i, status=200) for i in range(30)]
    assert rule_web_vulnerability_scan(events, RuleConfig()) == []


def test_exploit_payloads_detected():
    events = [
        req("9.9.9.9", "/p?id=1 UNION SELECT password FROM users", 0),
        req("9.9.9.9", "/download?file=../../etc/passwd", 5),
        req("9.9.9.9", "/s?q=<script>alert(1)</script>", 10),
    ]
    findings = rule_web_exploit_attempt(events, RuleConfig())
    assert len(findings) == 1
    assert findings[0].technique == "T1190"
    assert findings[0].count == 3


def test_scanner_user_agent():
    events = [req("9.9.9.8", "/", 0, ua="sqlmap/1.7.2#stable")]
    findings = rule_scanner_signature(events, RuleConfig())
    assert len(findings) == 1
    assert "sqlmap" in findings[0].description


def test_off_hours_groups_by_account():
    events = [ok("10.0.0.5", "sara", 0)]  # 02:00
    findings = rule_off_hours_success(events, RuleConfig())
    assert len(findings) == 1
    assert findings[0].entity == "sara"


def test_off_hours_quiet_during_workday():
    daytime = Event(ts=datetime(2026, 12, 24, 11, 0), source="auth", raw="ok",
                    src_ip="10.0.0.5", user="sara", action="auth_ok")
    assert rule_off_hours_success([daytime], RuleConfig()) == []


def test_new_source_for_known_account():
    events = [ok("10.0.0.5", "sara", 3600 * i) for i in range(4)]
    events.append(ok("203.0.113.9", "sara", 3600 * 5))
    findings = rule_new_source_for_user(events, RuleConfig())
    assert len(findings) == 1
    assert findings[0].entity == "203.0.113.9"
    assert findings[0].technique == "T1078.004"


def test_new_source_quiet_for_first_login():
    events = [ok("203.0.113.9", "brand-new", 0)]
    assert rule_new_source_for_user(events, RuleConfig()) == []
