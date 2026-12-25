"""Group findings into incidents and score them.

An analyst does not triage raw alerts, they triage incidents. Grouping by
actor removes the duplicate-alert problem, and the risk score puts the worst
thing at the top of the queue.
"""

from __future__ import annotations

from collections import defaultdict

from .models import Finding, Incident, SEVERITY_ORDER


def _score(findings: list[Finding]) -> int:
    worst = max(f.severity_rank for f in findings)
    techniques = {f.technique for f in findings}
    volume = min(15, sum(f.count for f in findings) // 5)
    return min(100, worst * 20 + 8 * (len(techniques) - 1) + volume)


def _label(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "info"


def correlate(findings: list[Finding]) -> list[Incident]:
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        grouped[f.entity].append(f)

    incidents: list[Incident] = []
    for entity, group in grouped.items():
        group.sort(key=lambda f: f.first_seen)
        score = _score(group)
        incidents.append(Incident(
            entity=entity,
            findings=group,
            risk_score=score,
            severity=_label(score),
            first_seen=min(f.first_seen for f in group),
            last_seen=max(f.last_seen for f in group),
        ))
    incidents.sort(key=lambda i: (i.risk_score, i.last_seen), reverse=True)
    return incidents
