"""Command line entry point: run / evaluate / generate."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from .anomaly import detect_anomalies
from .correlate import correlate
from .parsers import load_events
from .report import render_html, render_markdown
from .rules import RuleConfig, run_rules


def analyse(inputs: list[str], use_ml: bool = True, cfg: RuleConfig | None = None,
            year: int | None = None):
    """Run the full pipeline and return (events, stats, findings, incidents)."""
    events, stats = load_events(inputs, year)
    findings = run_rules(events, cfg)
    if use_ml:
        covered = {f.entity for f in findings}
        findings += detect_anomalies(events, covered=covered)
        findings.sort(key=lambda f: (f.severity_rank, f.first_seen), reverse=True)
    incidents = correlate(findings)
    return events, stats, findings, incidents


def cmd_run(args) -> int:
    events, stats, findings, incidents = analyse(
        args.input, use_ml=not args.no_ml, year=args.year
    )
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    meta = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "input": ", ".join(args.input),
        "mode": "rules only" if args.no_ml else "rules + anomaly",
    }
    (out / "report.md").write_text(render_markdown(incidents, findings, stats, meta), encoding="utf-8")
    (out / "report.html").write_text(render_html(incidents, findings, stats, meta), encoding="utf-8")
    (out / "findings.json").write_text(
        json.dumps(
            {
                "meta": meta,
                "stats": stats,
                "incidents": [
                    {
                        "entity": i.entity,
                        "risk_score": i.risk_score,
                        "severity": i.severity,
                        "findings": [
                            {
                                "rule_id": f.rule_id,
                                "technique": f.technique,
                                "title": f.title,
                                "severity": f.severity,
                                "confidence": f.confidence,
                                "count": f.count,
                                "first_seen": f.first_seen.isoformat(),
                                "last_seen": f.last_seen.isoformat(),
                                "description": f.description,
                            }
                            for f in i.findings
                        ],
                    }
                    for i in incidents
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"events parsed : {stats['parsed']:,}  (rejected {stats['rejected']})")
    print(f"findings      : {len(findings)}")
    print(f"incidents     : {len(incidents)}")
    for i in incidents[:5]:
        print(f"  risk {i.risk_score:>3} {i.severity:<8} {i.entity:<16} "
              f"{', '.join(i.techniques)}")
    print(f"reports       : {out}/report.md  {out}/report.html  {out}/findings.json")
    return 0


def cmd_evaluate(args) -> int:
    from .evaluate import evaluate, render_results

    report = evaluate(Path(args.data), use_ml=not args.no_ml)
    text = render_results(report)
    print(text)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"written to {args.out}")
    return 0


def cmd_generate(args) -> int:
    script = Path(__file__).resolve().parent.parent / "datasets" / "generate.py"
    subprocess.run([sys.executable, str(script), "--out", args.out, "--seed", str(args.seed)], check=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="soc-triage",
        description="Turn raw Linux/web logs into ATT&CK-mapped, scored incidents.",
    )
    sub = ap.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="analyse logs and write reports")
    r.add_argument("--input", nargs="+", required=True, help="log file(s) or a directory")
    r.add_argument("--out", default="reports", help="output directory")
    r.add_argument("--no-ml", action="store_true", help="disable the anomaly layer")
    r.add_argument("--year", type=int, default=None, help="year for syslog lines (no year field)")
    r.set_defaults(func=cmd_run)

    e = sub.add_parser("evaluate", help="score the pipeline against labelled data")
    e.add_argument("--data", default="datasets/sample", help="dataset directory")
    e.add_argument("--out", default="evaluation_results.md")
    e.add_argument("--no-ml", action="store_true")
    e.set_defaults(func=cmd_evaluate)

    g = sub.add_parser("generate", help="regenerate the synthetic dataset")
    g.add_argument("--out", default="datasets/sample")
    g.add_argument("--seed", type=int, default=7)
    g.set_defaults(func=cmd_generate)

    args = ap.parse_args(argv)
    return args.func(args)
