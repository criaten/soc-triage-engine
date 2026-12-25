"""Score the pipeline against the labelled dataset.

A detection tool without a measured detection rate is a demo. This module
answers the only question a reviewer should care about: of the attacks that
were actually in the logs, how many did the pipeline surface, and how much
noise did it produce while doing it?
"""

from __future__ import annotations

import json
from pathlib import Path

from .cli import analyse
from .models import Finding

SEVERITIES = ["critical", "high", "medium", "low"]


def _match(findings: list[Finding], scenarios: list[dict]):
    """Match each labelled scenario to a finding with the same technique+actor."""
    used: set[int] = set()
    hits = []
    for sc in scenarios:
        found = None
        for idx, f in enumerate(findings):
            if idx in used:
                continue
            if f.technique == sc["technique"] and f.entity == sc["entity"]:
                found = f
                used.add(idx)
                break
        hits.append((sc, found))
    return hits, used


def evaluate(data_dir: Path, use_ml: bool = True) -> dict:
    truth = json.loads((data_dir / "ground_truth.json").read_text(encoding="utf-8"))
    scenarios = truth["scenarios"]
    events, stats, findings, incidents = analyse([str(data_dir)], use_ml=use_ml)

    unique: dict[tuple[str, str], Finding] = {}
    for f in findings:
        unique.setdefault((f.technique, f.entity), f)
    findings = list(unique.values())
    duplicates = 0
    hits, used = _match(findings, scenarios)
    tp = sum(1 for _, f in hits if f is not None)
    fn = len(scenarios) - tp
    fp = [f for idx, f in enumerate(findings) if idx not in used]

    precision = tp / (tp + len(fp)) if (tp + len(fp)) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    by_technique: dict[str, dict] = {}
    for sc, f in hits:
        row = by_technique.setdefault(
            sc["technique"], {"total": 0, "detected": 0, "detector": sc.get("expected_rule", "")}
        )
        row["total"] += 1
        row["detected"] += 1 if f is not None else 0

    return {
        "events": stats["parsed"],
        "rejected": stats["rejected"],
        "findings": len(findings),
        "incidents": len(incidents),
        "tp": tp,
        "fp": len(fp),
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "by_technique": by_technique,
        "hits": hits,
        "false_positives": fp,
        "use_ml": use_ml,
    }


def render_results(r: dict) -> str:
    lines = []
    add = lines.append
    add("# Detection evaluation")
    add("")
    add(f"Mode: **{'rules + anomaly' if r['use_ml'] else 'rules only'}**  ")
    add(f"Events parsed: {r['events']:,} (rejected lines: {r['rejected']})")
    add("")
    add("| Metric | Value |")
    add("|---|---|")
    add(f"| Labelled scenarios | {r['tp'] + r['fn']} |")
    add(f"| Detected (TP) | {r['tp']} |")
    add(f"| Missed (FN) | {r['fn']} |")
    add(f"| Unmatched findings (FP) | {r['fp']} |")
    add(f"| Precision | {r['precision']:.1%} |")
    add(f"| Recall | {r['recall']:.1%} |")
    add(f"| F1 | {r['f1']:.1%} |")
    add(f"| Incidents produced | {r['incidents']} |")
    add("")
    add("## Per technique")
    add("")
    add("| Technique | Detected | Scenarios | Detector |")
    add("|---|---|---|---|")
    for tech, row in sorted(r["by_technique"].items()):
        add(f"| {tech} | {row['detected']} | {row['total']} | `{row['detector']}` |")
    add("")
    add("## Scenario detail")
    add("")
    add("| Scenario | Technique | Actor | Detected by |")
    add("|---|---|---|---|")
    for sc, f in r["hits"]:
        add(f"| {sc['id']} | {sc['technique']} | `{sc['entity']}` | "
            f"{'`' + f.rule_id + '`' if f else '**missed**'} |")
    add("")
    if r["false_positives"]:
        add("## Unmatched findings")
        add("")
        add("| Rule | Technique | Actor | Severity | Description |")
        add("|---|---|---|---|---|")
        for f in r["false_positives"]:
            add(f"| {f.rule_id} | {f.technique} | `{f.entity}` | {f.severity} | {f.description[:110]} |")
        add("")
    return "\n".join(lines) + "\n"
