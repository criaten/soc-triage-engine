"""Core data structures for the detection pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Event:
    """One normalized telemetry record."""

    ts: datetime
    source: str
    raw: str
    src_ip: str | None = None
    user: str | None = None
    action: str | None = None
    status: int | None = None
    path: str | None = None
    method: str | None = None
    user_agent: str | None = None
    asset: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def entity(self) -> str:
        """The actor this event is attributed to (IP first, then user)."""
        return self.src_ip or self.user or "unknown"


@dataclass
class Finding:
    """A single detection produced by a rule or the anomaly model."""

    rule_id: str
    title: str
    technique: str
    technique_name: str
    tactic: str
    severity: str
    confidence: float
    entity: str
    first_seen: datetime
    last_seen: datetime
    count: int
    evidence: list[str]
    description: str

    @property
    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)


@dataclass
class Incident:
    """Findings from one entity, correlated into a single triage unit."""

    entity: str
    findings: list[Finding]
    risk_score: int
    severity: str
    first_seen: datetime
    last_seen: datetime

    @property
    def techniques(self) -> list[str]:
        seen: list[str] = []
        for f in self.findings:
            if f.technique not in seen:
                seen.append(f.technique)
        return seen
