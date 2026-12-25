"""Deterministic detection rules.

Each rule reasons over a time window and emits Findings. Rules are
deliberately transparent: a reviewer can read one function and know exactly
why an alert fired. The machine-learning layer in ``anomaly.py`` only ever
adds leads on top of these, it never replaces them.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from .attack import describe
from .models import Event, Finding


@dataclass
class RuleConfig:
    """Tunable thresholds. Defaults are documented in the README."""

    brute_window_min: int = 10
    brute_threshold: int = 8
    success_after_fail_window_min: int = 30
    stuffing_window_min: int = 10
    stuffing_threshold: int = 10
    stuffing_distinct_users: int = 5
    scan_window_min: int = 10
    scan_min_requests: int = 25
    scan_distinct_paths: int = 20
    scan_error_ratio: float = 0.6
    off_hours_start: int = 23
    off_hours_end: int = 6
    new_source_min_history: int = 3


# --- payload signatures -------------------------------------------------
SQLI = re.compile(r"(?i)(union[\s+]+select|'\s*or\s*'?1'?\s*=\s*'?1|sleep\(\d|benchmark\(|information_schema|concat\()")
TRAVERSAL = re.compile(r"(?i)(\.\./|%2e%2e%2f|/etc/passwd|win\.ini|/proc/self)")
XSS = re.compile(r"(?i)(<script|javascript:|onerror\s*=|alert\()")
CMDI = re.compile(r"(?i)(;\s*(cat|id|whoami|curl|wget)\b|\|\s*(whoami|id|nc)\b|`id`)")
SCANNER_UA = re.compile(r"(?i)(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|acunetix|nessus|zgrab|nuclei|ffuf|wfuzz|zaproxy)")
PROBE_PATHS = re.compile(r"(?i)^/(wp-login\.php|wp-admin|\.env|\.git/config|phpmyadmin|admin\.php|xmlrpc\.php|\.aws/credentials|actuator)")


def _sorted_by_entity(events: list[Event], action: str | None = None) -> dict[str, list[Event]]:
    grouped: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        if action is not None and ev.action != action:
            continue
        if ev.src_ip is None and ev.user is None:
            continue
        grouped[ev.entity].append(ev)
    for bucket in grouped.values():
        bucket.sort(key=lambda e: e.ts)
    return grouped


def _windows(events: list[Event], span: timedelta, qualifies):
    """Yield the first event chunk per region that satisfies ``qualifies``."""
    i, n = 0, len(events)
    while i < n:
        j = i
        while j < n and events[j].ts - events[i].ts <= span:
            j += 1
        chunk = events[i:j]
        if qualifies(chunk):
            yield chunk
            i = j
        else:
            i += 1


def _finding(rule_id, title, technique, severity, confidence, entity,
             first, last, count, evidence, description) -> Finding:
    name, tactic, _ = describe(technique)
    return Finding(
        rule_id=rule_id, title=title, technique=technique,
        technique_name=name, tactic=tactic, severity=severity,
        confidence=confidence, entity=entity, first_seen=first,
        last_seen=last, count=count, evidence=evidence[:5],
        description=description,
    )


# --- rules --------------------------------------------------------------
def rule_ssh_bruteforce(events: list[Event], cfg: RuleConfig) -> list[Finding]:
    out = []
    for ip, evs in _sorted_by_entity(events, "auth_fail").items():
        for chunk in _windows(
            evs, timedelta(minutes=cfg.brute_window_min),
            lambda c: len(c) >= cfg.brute_threshold,
        ):
            users = sorted({e.user for e in chunk if e.user})
            out.append(_finding(
                "SSH-001", "SSH brute force", "T1110.001", "high", 0.9, ip,
                chunk[0].ts, chunk[-1].ts, len(chunk),
                [e.raw for e in chunk[:5]],
                f"{len(chunk)} failed SSH authentications in "
                f"{cfg.brute_window_min} minutes against {len(users)} account(s): "
                f"{', '.join(users[:5])}.",
            ))
            break
    return out


def rule_credential_stuffing(events: list[Event], cfg: RuleConfig) -> list[Finding]:
    out = []
    for ip, evs in _sorted_by_entity(events, "auth_fail").items():
        def qualifies(chunk):
            return (
                len(chunk) >= cfg.stuffing_threshold
                and len({e.user for e in chunk if e.user}) >= cfg.stuffing_distinct_users
            )
        for chunk in _windows(evs, timedelta(minutes=cfg.stuffing_window_min), qualifies):
            users = {e.user for e in chunk if e.user}
            out.append(_finding(
                "SSH-002", "Credential stuffing pattern", "T1110.004", "high", 0.85, ip,
                chunk[0].ts, chunk[-1].ts, len(chunk),
                [e.raw for e in chunk[:5]],
                f"{len(chunk)} failed logins across {len(users)} distinct usernames "
                f"in {cfg.stuffing_window_min} minutes from one source.",
            ))
            break
    return out


def rule_success_after_failure(events: list[Event], cfg: RuleConfig) -> list[Finding]:
    out = []
    fails = _sorted_by_entity(events, "auth_fail")
    oks = _sorted_by_entity(events, "auth_ok")
    span = timedelta(minutes=cfg.success_after_fail_window_min)
    for ip, successes in oks.items():
        prior = fails.get(ip, [])
        if not prior:
            continue
        for ok in successes:
            recent = [f for f in prior if ok.ts - span <= f.ts <= ok.ts]
            if len(recent) >= 3:
                out.append(_finding(
                    "SSH-003", "Successful login after repeated failures", "T1078",
                    "critical", 0.95, ip, recent[0].ts, ok.ts, len(recent) + 1,
                    [e.raw for e in recent[:4]] + [ok.raw],
                    f"Account '{ok.user}' authenticated from {ip} after "
                    f"{len(recent)} failed attempts - consistent with a "
                    f"successful password guess.",
                ))
                break
    return out


def rule_web_vulnerability_scan(events: list[Event], cfg: RuleConfig) -> list[Finding]:
    out = []
    for ip, evs in _sorted_by_entity(events, "http_request").items():
        def qualifies(chunk):
            if len(chunk) < cfg.scan_min_requests:
                return False
            paths = {e.path for e in chunk if e.path}
            errors = sum(1 for e in chunk if (e.status or 0) >= 400)
            return (
                len(paths) >= cfg.scan_distinct_paths
                and errors / len(chunk) >= cfg.scan_error_ratio
            )
        for chunk in _windows(evs, timedelta(minutes=cfg.scan_window_min), qualifies):
            paths = {e.path for e in chunk if e.path}
            errors = sum(1 for e in chunk if (e.status or 0) >= 400)
            out.append(_finding(
                "WEB-001", "Automated vulnerability scanning", "T1595.002",
                "medium", 0.85, ip, chunk[0].ts, chunk[-1].ts, len(chunk),
                [e.raw for e in chunk[:5]],
                f"{len(chunk)} requests to {len(paths)} distinct paths in "
                f"{cfg.scan_window_min} minutes, {errors} of them errors "
                f"({errors / len(chunk):.0%}) - enumeration behaviour.",
            ))
            break
    return out


def rule_web_exploit_attempt(events: list[Event], cfg: RuleConfig) -> list[Finding]:
    out = []
    hits: dict[str, list[Event]] = defaultdict(list)
    labels: dict[str, set[str]] = defaultdict(set)
    for ev in events:
        if ev.action != "http_request":
            continue
        haystack = " ".join(filter(None, [ev.path, ev.extra.get("query", ""), ev.raw]))
        for label, pattern in (
            ("SQL injection", SQLI), ("Path traversal", TRAVERSAL),
            ("Cross-site scripting", XSS), ("Command injection", CMDI),
        ):
            if pattern.search(haystack):
                hits[ev.entity].append(ev)
                labels[ev.entity].add(label)
                break
    for ip, evs in hits.items():
        evs.sort(key=lambda e: e.ts)
        out.append(_finding(
            "WEB-002", "Web exploitation attempt", "T1190", "high", 0.8, ip,
            evs[0].ts, evs[-1].ts, len(evs),
            [e.raw for e in evs[:5]],
            "Requests carrying exploitation payloads: "
            + ", ".join(sorted(labels[ip])) + ".",
        ))
    return out


def rule_scanner_signature(events: list[Event], cfg: RuleConfig) -> list[Finding]:
    out = []
    hits: dict[str, list[Event]] = defaultdict(list)
    tools: dict[str, set[str]] = defaultdict(set)
    for ev in events:
        if ev.action != "http_request":
            continue
        m = SCANNER_UA.search(ev.user_agent or "")
        if m:
            hits[ev.entity].append(ev)
            tools[ev.entity].add(m.group(1).lower())
            continue
        if ev.path and PROBE_PATHS.search(ev.path):
            hits[ev.entity].append(ev)
            tools[ev.entity].add("common-probe")
    for ip, evs in hits.items():
        evs.sort(key=lambda e: e.ts)
        out.append(_finding(
            "WEB-003", "Scanner tooling signature", "T1595.002", "medium", 0.75, ip,
            evs[0].ts, evs[-1].ts, len(evs), [e.raw for e in evs[:5]],
            "Requests from known offensive tooling or against high-value probe "
            f"paths ({', '.join(sorted(tools[ip]))}).",
        ))
    return out


def rule_off_hours_success(events: list[Event], cfg: RuleConfig) -> list[Finding]:
    """Grouped by account, not by source: this is about the human's pattern."""
    out = []
    by_user: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        if ev.action == "auth_ok" and ev.user:
            by_user[ev.user].append(ev)
    for user, evs in by_user.items():
        evs.sort(key=lambda e: e.ts)
        odd = [
            e for e in evs
            if e.ts.hour >= cfg.off_hours_start or e.ts.hour < cfg.off_hours_end
        ]
        if not odd:
            continue
        out.append(_finding(
            "AUTH-001", "Off-hours authentication", "T1078", "low", 0.5, user,
            odd[0].ts, odd[-1].ts, len(odd), [e.raw for e in odd[:5]],
            f"{len(odd)} successful authentication(s) outside working hours "
            f"({cfg.off_hours_end:02d}:00-{cfg.off_hours_start:02d}:00).",
        ))
    return out


def rule_new_source_for_user(events: list[Event], cfg: RuleConfig) -> list[Finding]:
    """A known account authenticating from an IP it has never used before."""
    out = []
    history: dict[str, set[str]] = defaultdict(set)
    logins: dict[str, int] = defaultdict(int)
    for ev in sorted((e for e in events if e.action == "auth_ok"), key=lambda e: e.ts):
        if not ev.user or not ev.src_ip:
            continue
        seen = history[ev.user]
        if ev.src_ip not in seen and logins[ev.user] >= cfg.new_source_min_history:
            out.append(_finding(
                "AUTH-002", "Known account, new source address", "T1078.004",
                "medium", 0.6, ev.src_ip, ev.ts, ev.ts, 1, [ev.raw],
                f"'{ev.user}' authenticated from {ev.src_ip}, an address not seen "
                f"in the previous {logins[ev.user]} successful logins for this account.",
            ))
        seen.add(ev.src_ip)
        logins[ev.user] += 1
    return out


RULES = (
    rule_ssh_bruteforce,
    rule_credential_stuffing,
    rule_success_after_failure,
    rule_web_vulnerability_scan,
    rule_web_exploit_attempt,
    rule_scanner_signature,
    rule_off_hours_success,
    rule_new_source_for_user,
)


def run_rules(events: list[Event], cfg: RuleConfig | None = None) -> list[Finding]:
    cfg = cfg or RuleConfig()
    findings: list[Finding] = []
    for rule in RULES:
        findings.extend(rule(events, cfg))
    findings.sort(key=lambda f: (f.severity_rank, f.first_seen), reverse=True)
    return findings
