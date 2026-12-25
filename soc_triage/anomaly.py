"""Unsupervised layer: find actors that behave unlike everyone else.

Rules catch what you already thought of. This layer answers a different
question - "who looks nothing like the rest of the population?" - and hands
the analyst a short, ranked list to review.

How it works
------------
1. Every source address becomes one behavioural vector (nine features).
2. The baseline is the population of actors the rules did *not* flag. That
   keeps known-bad traffic from widening what "normal" means.
3. Each feature is scored with a robust z-score (median absolute deviation).
   MAD is used first because it is not dragged around by the outliers we are
   looking for; standard deviation is only the fallback when MAD is zero.
4. An actor is a lead when its worst feature is more than ``threshold``
   robust deviations from the median.

Volume features (total events, peak per minute) are deliberately *not*
scored. A backup job or an uptime monitor is high-volume and completely
normal, and scoring volume buries the leads that matter.

Two methods are available: ``robust`` (default) and ``iforest``.
"""

from __future__ import annotations

import math
from collections import defaultdict

import numpy as np

from .attack import describe
from .models import Event, Finding

FEATURES = [
    "fail_ratio",
    "log_users",
    "log_failed_users",
    "failed_user_diversity",
    "error_ratio",
    "off_hours_auth_ratio",
    "log_user_agents",
    "path_diversity",
    "log_paths",
]

# Which technique a dominant anomalous feature suggests. This is a hypothesis
# for the analyst, not a verdict - hence the capped confidence.
FEATURE_HYPOTHESIS = {
    "fail_ratio": ("T1110.001", "Behavioural outlier: probable credential attack"),
    "log_failed_users": ("T1110.001", "Behavioural outlier: probable credential attack"),
    "log_users": ("T1110.001", "Behavioural outlier: probable credential attack"),
    "failed_user_diversity": ("T1110.003", "Behavioural outlier: probable password spraying"),
    "error_ratio": ("T1595.002", "Behavioural outlier: probable automated enumeration"),
    "path_diversity": ("T1595.002", "Behavioural outlier: probable automated enumeration"),
    "log_paths": ("T1595.002", "Behavioural outlier: probable automated enumeration"),
    "off_hours_auth_ratio": ("T1078", "Behavioural outlier: authentication outside normal hours"),
    "log_user_agents": ("ANOMALY", "Behavioural outlier (no rule matched)"),
}


def _features(events: list[Event]) -> tuple[np.ndarray, list[str], list[int]]:
    grouped: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        if ev.src_ip:
            grouped[ev.src_ip].append(ev)

    entities, rows, volumes = [], [], []
    for entity, evs in grouped.items():
        n = len(evs)
        if n < 3:
            continue
        auth = [e for e in evs if e.action in {"auth_ok", "auth_fail", "auth_invalid_user"}]
        fails = sum(1 for e in evs if e.action == "auth_fail")
        errors = sum(1 for e in evs if (e.status or 0) >= 400)
        off_hours = sum(1 for e in auth if e.ts.hour >= 23 or e.ts.hour < 6)
        users = {e.user for e in evs if e.user}
        failed_users = {e.user for e in evs if e.user and e.action == "auth_fail"}
        paths = {e.path for e in evs if e.path}
        uas = {e.user_agent for e in evs if e.user_agent}

        rows.append([
            fails / n,
            math.log1p(len(users)),
            math.log1p(len(failed_users)),
            len(failed_users) / fails if fails else 0.0,
            errors / n,
            off_hours / len(auth) if auth else 0.0,
            math.log1p(len(uas)),
            len(paths) / n,
            math.log1p(len(paths)),
        ])
        entities.append(entity)
        volumes.append(n)

    return np.asarray(rows, dtype=float), entities, volumes


def _robust_scores(matrix: np.ndarray, baseline: np.ndarray) -> np.ndarray:
    median = np.median(baseline, axis=0)
    mad = np.median(np.abs(baseline - median), axis=0) * 1.4826
    std = baseline.std(axis=0)
    scale = np.where(mad > 1e-6, mad, np.maximum(std, 0.02))
    return np.max(np.abs(matrix - median) / scale, axis=1), median, scale


def _iforest_scores(matrix, baseline, contamination, random_state):
    from sklearn.ensemble import IsolationForest

    model = IsolationForest(
        n_estimators=200, contamination=contamination, random_state=random_state
    )
    model.fit(baseline)
    return -model.decision_function(matrix)


def detect_anomalies(
    events: list[Event],
    covered: set[str] | None = None,
    method: str = "robust",
    threshold: float = 3.5,
    contamination: float = 0.08,
    min_entities: int = 10,
    max_leads: int = 5,
    random_state: int = 42,
) -> list[Finding]:
    """Return one lead per actor the model ranks as an outlier."""
    covered = covered or set()
    matrix, entities, volumes = _features(events)
    if len(entities) < min_entities:
        return []

    baseline_idx = [i for i, e in enumerate(entities) if e not in covered]
    baseline = matrix[baseline_idx] if len(baseline_idx) >= 8 else matrix

    if method == "iforest":
        scores = _iforest_scores(matrix, baseline, contamination, random_state)
        cutoff = float(np.quantile(scores, 1 - contamination))
        median = np.median(baseline, axis=0)
        scale = np.ones(matrix.shape[1])
    else:
        scores, median, scale = _robust_scores(matrix, baseline)
        cutoff = threshold

    findings: list[Finding] = []
    for idx, entity in enumerate(entities):
        if entity in covered or scores[idx] < cutoff:
            continue
        z = np.abs(matrix[idx] - median) / scale
        top = int(np.argmax(z))
        feature = FEATURES[top]
        technique, title = FEATURE_HYPOTHESIS.get(
            feature, ("ANOMALY", "Behavioural outlier (no rule matched)")
        )
        # A credential anomaly whose failures span many accounts is spraying,
        # not a single-account brute force.
        if technique == "T1110.001" and matrix[idx][FEATURES.index("failed_user_diversity")] >= 0.5:
            technique = "T1110.003"
            title = "Behavioural outlier: probable password spraying"
        name, tactic, _ = describe(technique)
        evs = sorted((e for e in events if e.src_ip == entity), key=lambda e: e.ts)
        findings.append(Finding(
            rule_id="ML-001",
            title=title,
            technique=technique,
            technique_name=name,
            tactic=tactic,
            severity="medium" if scores[idx] >= 6 else "low",
            confidence=round(min(0.65, 0.30 + float(scores[idx]) / 40), 2),
            entity=entity,
            first_seen=evs[0].ts,
            last_seen=evs[-1].ts,
            count=volumes[idx],
            evidence=[e.raw for e in evs[:5]],
            description=(
                f"Source {entity} ({volumes[idx]} events) is "
                f"{float(scores[idx]):.1f} robust deviations from the baseline "
                f"on '{feature}' ({matrix[idx][top]:.2f} vs median "
                f"{median[top]:.2f}). No deterministic rule explained this "
                f"activity - analyst review required."
            ),
        ))

    findings.sort(key=lambda f: f.confidence, reverse=True)
    return findings[:max_leads]
