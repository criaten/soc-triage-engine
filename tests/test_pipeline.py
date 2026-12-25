"""End-to-end behaviour on the labelled dataset."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from soc_triage.cli import analyse  # noqa: E402
from soc_triage.correlate import correlate  # noqa: E402
from soc_triage.evaluate import evaluate  # noqa: E402
from soc_triage.models import Finding  # noqa: E402

DATA = Path(__file__).resolve().parent.parent / "datasets" / "sample"


def test_pipeline_runs_on_sample_dataset():
    events, stats, findings, incidents = analyse([str(DATA)], year=2026)
    assert stats["parsed"] > 3000
    assert findings
    assert incidents
    # Every incident carries at least one finding and a bounded risk score.
    for inc in incidents:
        assert inc.findings
        assert 0 <= inc.risk_score <= 100


def test_incidents_are_ranked_by_risk():
    _, _, _, incidents = analyse([str(DATA)], year=2026)
    scores = [i.risk_score for i in incidents]
    assert scores == sorted(scores, reverse=True)


def test_rules_only_mode_loses_the_spraying_lead():
    _, _, with_ml, _ = analyse([str(DATA)], use_ml=True, year=2026)
    _, _, without_ml, _ = analyse([str(DATA)], use_ml=False, year=2026)
    assert len(with_ml) > len(without_ml)
    assert not any(f.rule_id == "ML-001" for f in without_ml)


def test_evaluation_detects_every_labelled_scenario():
    report = evaluate(DATA, use_ml=True)
    assert report["fn"] == 0
    assert report["tp"] == 12
    assert report["recall"] == 1.0


def test_rules_only_evaluation_misses_exactly_one():
    report = evaluate(DATA, use_ml=False)
    assert report["fn"] == 1


def test_correlate_groups_by_entity_and_scores():
    from datetime import datetime

    f1 = Finding("R1", "t", "T1110.001", "Brute Force", "Credential Access", "high", 0.9,
                 "1.2.3.4", datetime(2026, 12, 24, 1), datetime(2026, 12, 24, 2), 10, [], "")
    f2 = Finding("R2", "t", "T1078", "Valid Accounts", "Initial Access", "critical", 0.9,
                 "1.2.3.4", datetime(2026, 12, 24, 2), datetime(2026, 12, 24, 3), 1, [], "")
    incidents = correlate([f1, f2])
    assert len(incidents) == 1
    assert incidents[0].entity == "1.2.3.4"
    assert incidents[0].severity == "critical"
    assert set(incidents[0].techniques) == {"T1110.001", "T1078"}
