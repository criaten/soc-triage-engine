# soc-triage-engine

**Turns raw Linux and web-server logs into MITRE ATT&CK-mapped, risk-scored incidents — and measures its own detection rate on a labelled dataset you can regenerate in one command.**

Most student security projects are a screenshot of a SIEM dashboard. This one is a small detection pipeline you can run, break, and audit: eight transparent detection rules, an unsupervised layer that catches what the rules miss, incident correlation, and a report a human can actually triage.

```bash
pip install -r requirements.txt
python -m soc_triage generate                 # build the labelled dataset
python -m soc_triage run --input datasets/sample --year 2026
python -m soc_triage evaluate --data datasets/sample
```

![Report screenshot](docs/screenshots/report-top.png)

---

## Why this exists

An entry-level SOC analyst spends the first year of the job doing one thing: taking a queue of alerts and deciding which ones matter. That is a skill you can demonstrate without access to a corporate network — if you can show the pipeline end to end, from raw log line to a triaged incident with a recommended response.

So the goal here was not "use a SIEM". It was: **parse real log formats, detect real attack patterns, map them to ATT&CK, group the noise into incidents, and prove the whole thing works with numbers instead of adjectives.**

## What it does

```
auth.log ─┐
access.log ├─► parsers ─► 8 detection rules ─┐
events.jsonl ┘                (deterministic) │
                                             ├─► correlation ─► risk score ─► Markdown + HTML report
                        anomaly layer ───────┘        (per actor)              + findings.json
                     (unsupervised, additive)
```

1. **Ingest** three formats: OpenSSH `auth.log`, Apache/Nginx combined access logs, and a canonical JSONL schema for anything else. Malformed lines are counted, not fatal — 800 non-security lines in the sample dataset are rejected cleanly.
2. **Detect** with eight rules, each one readable in under a minute: brute force, credential stuffing, successful login after failures, web enumeration, exploitation payloads, scanner tooling, off-hours authentication, and known account from a new address.
3. **Add leads** with an unsupervised layer that scores each source address against the behaviour of everyone else. It only ever *adds* to the rules, never suppresses them.
4. **Correlate** findings per actor into incidents and rank them by a risk score, so the queue is ordered the way an analyst works it.
5. **Report** to Markdown, a self-contained HTML dashboard, and JSON.

## Results

Both modes are measured against the same labelled dataset: 3,981 parsed events over 24 hours, with 12 injected attack scenarios across 7 ATT&CK techniques.

| Mode | Detected | Missed | False positives | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Rules only | 11 / 12 | 1 | 0 | 100% | 91.7% | 95.7% |
| **Rules + anomaly** | **12 / 12** | **0** | **0** | **100%** | **100%** | **100%** |

The scenario the rules miss is deliberate: a **password-spraying campaign** that makes one attempt against each of 45 accounts over eight hours. No rate threshold fires — never eight failures in ten minutes, never five usernames in one window — so the only thing that catches it is the shape of the behaviour.

```
$ python -m soc_triage evaluate --data datasets/sample

| Technique | Detected | Scenarios | Detector |
|-----------|----------|-----------|----------|
| T1078     | 2        | 2         | SSH-003  |
| T1110.001 | 4        | 4         | SSH-001  |
| T1110.003 | 1        | 1         | ML-001   |
| T1110.004 | 1        | 1         | SSH-002  |
| T1190     | 2        | 2         | WEB-002  |
| T1595.002 | 1        | 1         | WEB-001  |
| T1078.004 | 1        | 1         | AUTH-002 |
```

**Read this table honestly.** 100% recall on a synthetic benchmark is not a claim about real networks — it means the pipeline does what it was designed to do on data whose ground truth I control. Real logs are messier, and the limitations section says exactly where this would degrade.

## Detection rules

| ID | Rule | ATT&CK | Default threshold | Severity |
|---|---|---|---|---|
| SSH-001 | SSH brute force | T1110.001 | 8 failures / 10 min / source | high |
| SSH-002 | Credential stuffing | T1110.004 | 10 failures across 5+ accounts / 10 min | high |
| SSH-003 | Success after repeated failures | T1078 | 3+ failures then a success / 30 min | critical |
| WEB-001 | Automated vulnerability scanning | T1595.002 | 25 requests, 20+ paths, 60%+ errors / 10 min | medium |
| WEB-002 | Web exploitation attempt | T1190 | SQLi / traversal / XSS / command-injection signatures | high |
| WEB-003 | Scanner tooling signature | T1595.002 | sqlmap, nikto, nmap, nuclei, common probe paths | medium |
| AUTH-001 | Off-hours authentication | T1078 | success outside 06:00–23:00, grouped by account | low |
| AUTH-002 | Known account, new source | T1078.004 | new IP after 3+ prior logins | medium |

Thresholds live in `RuleConfig` in `soc_triage/rules.py` — one dataclass, no config sprawl.

## The anomaly layer

Every source address becomes a nine-feature behavioural vector (failure ratio, distinct accounts touched, account diversity of failures, error ratio, off-hours authentication ratio, user-agent diversity, path diversity…). Then:

- **The baseline is the actors the rules did not flag.** Known-bad traffic should not widen what "normal" means.
- **Scoring uses median absolute deviation, not mean and standard deviation.** MAD is not dragged around by the outliers we are hunting; standard deviation is only the fallback when MAD is zero.
- **Volume is not scored.** A backup job or an uptime monitor is high-volume and completely normal. Scoring raw volume buries the leads that matter — an early version of this scored total events and flagged the health-check monitor before the attacker.
- **The output is a hypothesis, not a verdict.** Each lead names the feature that made the actor stand out, and confidence is capped at 0.65.

`--method iforest` switches to Isolation Forest for comparison.

## Risk scoring

Each incident is scored `worst_severity × 20 + 8 × (techniques − 1) + min(15, events / 5)`, capped at 100. An actor who only brute-forced lands around 75; the same actor who *succeeded* jumps past 95, because a breach after a brute force is a different incident from a failed attempt. The scoring function is 15 lines in `soc_triage/correlate.py`.

## Quickstart

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python -m soc_triage generate --out datasets/sample --seed 7
python -m soc_triage run --input datasets/sample --out reports --year 2026
python -m soc_triage evaluate --data datasets/sample --out evaluation_results.md

# or: make demo
```

Point it at your own logs:

```bash
python -m soc_triage run --input /var/log/auth.log /var/log/nginx/access.log --out reports
```

Syslog lines have no year field, so `--year` sets it (defaults to the current year).

## Design decisions worth defending in an interview

**Rules first, ML second.** A detection an analyst cannot explain is a detection they will not trust at 3am. Every rule is a pure function with a documented threshold; the model only adds candidates on top of them.

**Reproducibility over realism.** The dataset is generated from a seed, so anyone who clones this repo gets identical numbers. That is what makes the evaluation table a measurement instead of a claim. RFC 5737 documentation ranges are used throughout, so nothing points at a real host.

**Parsers never raise.** Bad lines increment a counter. A log pipeline that dies on one malformed record is useless in production, and the rejection count is itself a signal — a spike usually means a format changed upstream.

**Incidents, not alerts.** Grouping by actor is what removes duplicate-alert fatigue. Ten brute-force alerts from one IP is one incident.

**No heavy dependencies.** Two: NumPy and scikit-learn (and scikit-learn only for the optional Isolation Forest). Everything else is the standard library, so the whole thing runs anywhere Python does.

## Limitations

- **Synthetic data.** The benchmark proves the pipeline works on labelled attacks it was designed around. It says nothing about recall on a real network. The honest next step is running it against a public dataset (CIC-IDS, BOTS, or the Splunk attack_data corpus) and reporting the drop.
- **Single-host scope.** No asset criticality, no identity context, no threat intel. A login from a new address is medium severity everywhere, when in reality it depends entirely on what that account can reach.
- **No allowlist.** Known-good infrastructure (the uptime monitor, the backup account) has to be excluded by hand. That is the first feature I would add.
- **Thresholds are untuned.** The defaults are defensible starting points, not results of tuning against a labelled corpus.

## What I would build next

1. Asset and identity context, so risk scoring reflects what an account can reach.
2. A YAML rule format with a Sigma-style schema, so detections can be shared instead of rewritten.
3. Validation against a public dataset, with the recall drop published in this README.
4. Streaming ingestion, so it can sit on a live log tail instead of a directory.

## Repository layout

```
soc_triage/
  parsers.py     three log formats → normalized events
  rules.py       eight deterministic detections + thresholds
  anomaly.py     unsupervised behavioural scoring
  correlate.py   findings → incidents + risk score
  report.py      Markdown and self-contained HTML output
  evaluate.py    precision / recall against labelled data
  attack.py      ATT&CK technique metadata
datasets/
  generate.py    seeded synthetic logs + ground truth
  sample/        committed output, so you can run without generating
tests/           28 unit and end-to-end tests
docs/            ATT&CK coverage and report screenshot
reports/         sample output committed for browsing
```

## Author

Amaar Mohamed Helmy — third-year Cyber Security student, Faculty of Artificial Intelligence, Delta University for Science and Technology.

MIT licensed.
