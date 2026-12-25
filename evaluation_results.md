# Detection evaluation

Mode: **rules + anomaly**  
Events parsed: 3,981 (rejected lines: 800)

| Metric | Value |
|---|---|
| Labelled scenarios | 12 |
| Detected (TP) | 12 |
| Missed (FN) | 0 |
| Unmatched findings (FP) | 0 |
| Precision | 100.0% |
| Recall | 100.0% |
| F1 | 100.0% |
| Incidents produced | 10 |

## Per technique

| Technique | Detected | Scenarios | Detector |
|---|---|---|---|
| T1078 | 2 | 2 | `SSH-003` |
| T1078.004 | 1 | 1 | `AUTH-002` |
| T1110.001 | 4 | 4 | `SSH-001` |
| T1110.003 | 1 | 1 | `ML-001` |
| T1110.004 | 1 | 1 | `SSH-002` |
| T1190 | 2 | 2 | `WEB-002` |
| T1595.002 | 1 | 1 | `WEB-001` |

## Scenario detail

| Scenario | Technique | Actor | Detected by |
|---|---|---|---|
| ssh-brute-1 | T1110.001 | `203.0.113.45` | `SSH-001` |
| ssh-brute-2 | T1110.001 | `198.51.100.23` | `SSH-001` |
| ssh-breach-brute | T1110.001 | `192.0.2.77` | `SSH-001` |
| ssh-breach-breach | T1078 | `192.0.2.77` | `SSH-003` |
| cred-stuffing-1-brute | T1110.001 | `203.0.113.99` | `SSH-001` |
| cred-stuffing-1 | T1110.004 | `203.0.113.99` | `SSH-002` |
| spray-1 | T1110.003 | `203.0.113.180` | `ML-001` |
| web-scan-1 | T1595.002 | `198.51.100.140` | `WEB-001` |
| web-sqli-1 | T1190 | `192.0.2.201` | `WEB-002` |
| web-traversal-1 | T1190 | `192.0.2.202` | `WEB-002` |
| off-hours-1 | T1078 | `ahmed.m` | `AUTH-001` |
| new-source-1 | T1078.004 | `192.0.2.88` | `AUTH-002` |

