"""Report renderers: Markdown for the repo, HTML for the browser."""

from __future__ import annotations

import html
from datetime import datetime

from .attack import TECHNIQUES, describe
from .models import Finding, Incident

PLAYBOOK = {
    "T1110.001": "Block the source at the edge, confirm no account was compromised, force a password reset if a success followed.",
    "T1110.004": "Treat as a password-reuse campaign: check which usernames exist, enable lockout or MFA, notify affected staff.",
    "T1078": "Validate the session with the account owner, revoke active sessions and tokens, review what the account touched.",
    "T1078.004": "Confirm the new address with the account owner before assuming compromise; check MFA enrollment history.",
    "T1595.002": "Rate-limit and block the source, confirm nothing returned 200 on sensitive paths, no action beyond monitoring if all responses were errors.",
    "T1190": "Inspect the payload, confirm the application did not execute it, patch or add a WAF rule for the pattern.",
    "ANOMALY": "Compare against the baseline by hand; promote to a new rule once you understand the behaviour.",
}


def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def _coverage(findings: list[Finding]) -> list[tuple[str, str, str, int, int]]:
    """(technique, name, tactic, findings, distinct actors)"""
    rows: dict[str, list[Finding]] = {}
    for f in findings:
        rows.setdefault(f.technique, []).append(f)
    out = []
    for tech, group in sorted(rows.items(), key=lambda kv: -len(kv[1])):
        name, tactic, _ = describe(tech)
        out.append((tech, name, tactic, len(group), len({f.entity for f in group})))
    return out


def render_markdown(
    incidents: list[Incident],
    findings: list[Finding],
    stats: dict,
    meta: dict,
) -> str:
    lines: list[str] = []
    add = lines.append
    add("# SOC Triage Report")
    add("")
    add(f"Generated: {meta.get('generated_at', _fmt(datetime.now()))}  ")
    add(f"Input: `{meta.get('input', 'n/a')}`  ")
    add(f"Detection mode: {meta.get('mode', 'rules + anomaly')}")
    add("")
    add("## Executive summary")
    add("")
    add(f"- Events parsed: **{stats.get('parsed', 0):,}** "
        f"({stats.get('rejected', 0)} lines rejected, {stats.get('files', 0)} files)")
    add(f"- Findings: **{len(findings)}** across **{len(incidents)}** incidents")
    crit = sum(1 for i in incidents if i.severity == "critical")
    high = sum(1 for i in incidents if i.severity == "high")
    add(f"- Critical: **{crit}**, High: **{high}**")
    add("")
    if incidents:
        add("### Queue (highest risk first)")
        add("")
        add("| # | Risk | Actor | Findings | First seen | Techniques |")
        add("|---|------|-------|----------|------------|------------|")
        for idx, inc in enumerate(incidents, 1):
            add(f"| {idx} | {inc.risk_score} ({inc.severity}) | `{inc.entity}` | "
                f"{len(inc.findings)} | {_fmt(inc.first_seen)} | "
                f"{', '.join(inc.techniques)} |")
        add("")

    add("## ATT&CK coverage")
    add("")
    add("| Technique | Name | Tactic | Findings | Actors |")
    add("|---|---|---|---|---|")
    for tech, name, tactic, count, actors in _coverage(findings):
        add(f"| [{tech}](https://attack.mitre.org/techniques/{tech.replace('.', '/')}/) "
            f"| {name} | {tactic} | {count} | {actors} |")
    add("")

    add("## Incidents")
    add("")
    for idx, inc in enumerate(incidents, 1):
        add(f"### {idx}. `{inc.entity}` - risk {inc.risk_score} ({inc.severity})")
        add("")
        add(f"Window: {_fmt(inc.first_seen)} to {_fmt(inc.last_seen)}")
        add("")
        for f in inc.findings:
            add(f"**{f.rule_id} · {f.title}** - {f.technique} {f.technique_name} "
                f"(severity {f.severity}, confidence {f.confidence:.2f}, {f.count} events)")
            add("")
            add(f.description)
            add("")
            play = PLAYBOOK.get(f.technique)
            if play:
                add(f"*Recommended response:* {play}")
                add("")
            if f.evidence:
                add("<details><summary>Evidence</summary>")
                add("")
                add("```")
                for line in f.evidence:
                    add(line.strip())
                add("```")
                add("")
                add("</details>")
                add("")
    return "\n".join(lines) + "\n"


BADGE = {
    "critical": "#b3123c", "high": "#d9480f", "medium": "#b8860b",
    "low": "#2b6cb0", "info": "#555",
}


def render_html(
    incidents: list[Incident],
    findings: list[Finding],
    stats: dict,
    meta: dict,
) -> str:
    e = html.escape
    crit = sum(1 for i in incidents if i.severity == "critical")
    high = sum(1 for i in incidents if i.severity == "high")

    cards = "".join(
        f'<div class="card"><div class="k">{e(label)}</div><div class="v">{value}</div></div>'
        for label, value in (
            ("events parsed", f"{stats.get('parsed', 0):,}"),
            ("lines rejected", f"{stats.get('rejected', 0):,}"),
            ("incidents", str(len(incidents))),
            ("critical / high", f"{crit} / {high}"),
            ("techniques hit", str(len({f.technique for f in findings}))),
        )
    )

    cov_rows = "".join(
        f"<tr><td><a href='https://attack.mitre.org/techniques/{e(tech.replace('.', '/'))}/'>{e(tech)}</a></td>"
        f"<td>{e(name)}</td><td>{e(tactic)}</td><td class='num'>{count}</td><td class='num'>{actors}</td></tr>"
        for tech, name, tactic, count, actors in _coverage(findings)
    )

    blocks = []
    for idx, inc in enumerate(incidents, 1):
        items = []
        for f in inc.findings:
            ev = ""
            if f.evidence:
                ev = (
                    "<details><summary>Evidence</summary><pre>"
                    + e("\n".join(line.strip() for line in f.evidence))
                    + "</pre></details>"
                )
            play = PLAYBOOK.get(f.technique, "")
            items.append(
                f"<div class='finding'><div class='fhead'>"
                f"<span class='rid'>{e(f.rule_id)}</span> {e(f.title)} "
                f"<span class='tech'>{e(f.technique)}</span>"
                f"<span class='sev' style='background:{BADGE.get(f.severity, '#555')}'>{e(f.severity)}</span>"
                f"</div><p>{e(f.description)}</p>"
                + (f"<p class='play'><b>Response:</b> {e(play)}</p>" if play else "")
                + ev
                + "</div>"
            )
        blocks.append(
            f"<section class='inc'><h3>{idx}. <code>{e(inc.entity)}</code>"
            f"<span class='risk' style='background:{BADGE.get(inc.severity, '#555')}'>"
            f"risk {inc.risk_score} · {e(inc.severity)}</span></h3>"
            f"<div class='meta'>{e(_fmt(inc.first_seen))} → {e(_fmt(inc.last_seen))} · "
            f"{len(inc.findings)} findings · {e(', '.join(inc.techniques))}</div>"
            + "".join(items) + "</section>"
        )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SOC Triage Report</title>
<style>
:root {{ color-scheme: light; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  color:#1a1f26; background:#f5f6f8; }}
header {{ background:#10161d; color:#e8edf3; padding:28px 32px; }}
header h1 {{ margin:0 0 6px; font-size:22px; letter-spacing:.2px; }}
header .sub {{ color:#94a3b3; font-size:13px; }}
main {{ max-width:1080px; margin:0 auto; padding:24px 20px 64px; }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:26px; }}
.card {{ background:#fff; border:1px solid #e3e7ec; border-radius:10px; padding:14px 16px; }}
.card .k {{ font-size:11px; text-transform:uppercase; letter-spacing:.7px; color:#69737f; }}
.card .v {{ font-size:24px; font-weight:600; margin-top:2px; }}
h2 {{ font-size:15px; text-transform:uppercase; letter-spacing:.8px; color:#4a5563; margin:30px 0 10px; }}
table {{ width:100%; border-collapse:collapse; background:#fff; border:1px solid #e3e7ec; border-radius:10px; overflow:hidden; font-size:13.5px; }}
th,td {{ text-align:left; padding:9px 12px; border-bottom:1px solid #eef1f4; }}
th {{ background:#fafbfc; font-size:11px; text-transform:uppercase; letter-spacing:.6px; color:#69737f; }}
td.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
tr:last-child td {{ border-bottom:none; }}
a {{ color:#1f5fbf; text-decoration:none; }}
a:hover {{ text-decoration:underline; }}
.inc {{ background:#fff; border:1px solid #e3e7ec; border-radius:10px; padding:18px 20px; margin-bottom:16px; }}
.inc h3 {{ margin:0 0 4px; font-size:16px; display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
.inc code {{ background:#eef2f7; padding:2px 7px; border-radius:5px; font-size:14px; }}
.risk {{ color:#fff; font-size:11px; padding:3px 9px; border-radius:20px; font-weight:600; letter-spacing:.3px; }}
.meta {{ color:#69737f; font-size:12.5px; margin-bottom:14px; }}
.finding {{ border-top:1px solid #eef1f4; padding:12px 0 4px; }}
.fhead {{ font-weight:600; font-size:13.5px; display:flex; align-items:center; gap:8px; flex-wrap:wrap; }}
.rid {{ background:#eef2f7; color:#3b4653; font-weight:600; font-size:11.5px; padding:2px 7px; border-radius:5px; }}
.tech {{ font-weight:500; font-size:12px; color:#69737f; }}
.sev {{ color:#fff; font-size:10.5px; padding:2px 8px; border-radius:20px; text-transform:uppercase; letter-spacing:.5px; }}
.finding p {{ margin:6px 0; }}
.play {{ color:#3b4653; font-size:13.5px; }}
pre {{ background:#10161d; color:#dbe4ee; padding:12px; border-radius:8px; overflow-x:auto; font-size:12px; line-height:1.45; }}
details summary {{ cursor:pointer; color:#1f5fbf; font-size:13px; margin:4px 0; }}
footer {{ color:#69737f; font-size:12px; margin-top:36px; }}
</style></head>
<body>
<header>
  <h1>SOC Triage Report</h1>
  <div class="sub">{e(meta.get('generated_at', ''))} · input {e(meta.get('input', 'n/a'))} · mode {e(meta.get('mode', 'rules + anomaly'))}</div>
</header>
<main>
  <div class="cards">{cards}</div>
  <h2>ATT&amp;CK coverage</h2>
  <table><thead><tr><th>Technique</th><th>Name</th><th>Tactic</th><th class="num">Findings</th><th class="num">Actors</th></tr></thead>
  <tbody>{cov_rows}</tbody></table>
  <h2>Incident queue</h2>
  {''.join(blocks) if blocks else '<p>No incidents above threshold.</p>'}
  <footer>Generated by soc-triage-engine. Thresholds and rule logic live in <code>soc_triage/rules.py</code>.</footer>
</main>
</body></html>
"""
