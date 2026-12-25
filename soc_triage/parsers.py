"""Parsers that turn raw log lines into normalized Events.

Three input formats are supported:

* ``auth``  - OpenSSH ``sshd`` lines as written to /var/log/auth.log
* ``web``   - Apache/Nginx combined access log lines
* ``jsonl`` - a canonical one-event-per-line schema for anything else

Parsers never raise on a bad line: they return ``None`` and the caller counts
the line as unparsed. A detection tool that dies on one malformed record is
useless in production.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from .models import Event

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

_SYSLOG_TS = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
_SSHD_FAIL = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive/pam) for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
_SSHD_OK = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for "
    r"(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
_SSHD_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
_SSHD_DISCONNECT = re.compile(r"(?:Connection closed|Disconnected) by (?P<ip>\S+)")

_WEB_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)
_WEB_TS = re.compile(r"^(?P<d>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<y>\d{4}):(?P<hms>\d{2}:\d{2}:\d{2})")


def parse_auth_line(line: str, year: int, source: str = "auth") -> Event | None:
    """Parse one sshd line. Returns None when the line carries no signal."""
    m = _SYSLOG_TS.match(line)
    if not m:
        return None
    try:
        ts = datetime(
            year,
            MONTHS[m.group("mon")],
            int(m.group("day")),
            *[int(p) for p in m.group("hms").split(":")],
        )
    except (KeyError, ValueError):
        return None

    msg = m.group("msg")
    host = m.group("host")

    for pattern, action in ((_SSHD_FAIL, "auth_fail"), (_SSHD_OK, "auth_ok")):
        hit = pattern.search(msg)
        if hit:
            return Event(
                ts=ts, source=source, raw=line, src_ip=hit.group("ip"),
                user=hit.group("user"), action=action, asset=host,
            )

    hit = _SSHD_INVALID.search(msg)
    if hit:
        return Event(
            ts=ts, source=source, raw=line, src_ip=hit.group("ip"),
            user=hit.group("user"), action="auth_invalid_user", asset=host,
        )

    hit = _SSHD_DISCONNECT.search(msg)
    if hit:
        return Event(
            ts=ts, source=source, raw=line, src_ip=hit.group("ip"),
            action="disconnect", asset=host,
        )
    return None


def parse_web_line(line: str, source: str = "web") -> Event | None:
    """Parse one combined access-log line."""
    m = _WEB_LINE.match(line)
    if not m:
        return None
    t = _WEB_TS.match(m.group("ts"))
    if not t:
        return None
    ts = datetime(
        int(t.group("y")), MONTHS[t.group("mon")], int(t.group("d")),
        *[int(p) for p in t.group("hms").split(":")],
    )
    path = m.group("path")
    return Event(
        ts=ts,
        source=source,
        raw=line,
        src_ip=m.group("ip"),
        action="http_request",
        status=int(m.group("status")),
        path=path.split("?")[0],
        method=m.group("method"),
        user_agent=(m.group("ua") or "").strip(),
        asset=None,
        extra={"query": path.split("?")[1] if "?" in path else ""},
    )


def parse_jsonl_line(line: str) -> Event | None:
    """Parse the canonical JSONL schema."""
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict) or "ts" not in obj:
        return None
    try:
        ts = datetime.fromisoformat(str(obj["ts"]).replace("Z", "+00:00"))
    except ValueError:
        return None
    known = {"ts", "source", "src_ip", "user", "action", "status", "path",
             "method", "user_agent", "asset"}
    return Event(
        ts=ts,
        source=str(obj.get("source", "json")),
        raw=line,
        src_ip=obj.get("src_ip"),
        user=obj.get("user"),
        action=obj.get("action"),
        status=obj.get("status"),
        path=obj.get("path"),
        method=obj.get("method"),
        user_agent=obj.get("user_agent"),
        asset=obj.get("asset"),
        extra={k: v for k, v in obj.items() if k not in known},
    )


def detect_format(path: Path) -> str:
    name = path.name.lower()
    if name.endswith(".jsonl") or name.endswith(".json"):
        return "jsonl"
    if "access" in name or "web" in name or name.endswith(".http"):
        return "web"
    if "auth" in name or name.endswith(".syslog") or "secure" in name:
        return "auth"
    # Fall back to sniffing the first non-empty line.
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.strip():
                    return "web" if _WEB_LINE.match(line) else "auth"
    except OSError:
        pass
    return "auth"


def load_events(paths: list[str | Path], year: int | None = None) -> tuple[list[Event], dict]:
    """Load every supported file into one time-sorted event list.

    Returns ``(events, stats)`` where stats records lines read and lines the
    parsers rejected, so the report can show ingestion quality.
    """
    year = year or datetime.now().year
    events: list[Event] = []
    stats = {"files": 0, "lines": 0, "parsed": 0, "rejected": 0, "by_format": {}}

    for p in paths:
        path = Path(p)
        if path.is_dir():
            files = sorted(
                q for q in path.rglob("*")
                if q.is_file() and q.suffix.lower() in {".log", ".txt", ".jsonl", ".http", ".syslog"}
            )
        else:
            files = [path]
        for f in files:
            fmt = detect_format(f)
            stats["files"] += 1
            stats["by_format"][fmt] = stats["by_format"].get(fmt, 0) + 1
            with f.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.rstrip("\n")
                    if not line.strip():
                        continue
                    stats["lines"] += 1
                    if fmt == "web":
                        ev = parse_web_line(line)
                    elif fmt == "jsonl":
                        ev = parse_jsonl_line(line)
                    else:
                        ev = parse_auth_line(line, year)
                    if ev is None:
                        stats["rejected"] += 1
                    else:
                        events.append(ev)

    events.sort(key=lambda e: e.ts)
    stats["parsed"] = len(events)
    return events, stats
