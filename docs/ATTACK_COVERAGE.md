# ATT&CK coverage

What this pipeline detects, what it deliberately does not, and where the gaps are.

## Covered techniques

| Technique | Name | Tactic | Detector | Signal it keys on |
|---|---|---|---|---|
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | Credential Access | `SSH-001`, `ML-001` | Failure volume per source inside a sliding window; behavioural outlier on failure ratio |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Brute Force: Password Spraying | Credential Access | `ML-001` | Many distinct accounts touched relative to total failures — no rate threshold can see this |
| [T1110.004](https://attack.mitre.org/techniques/T1110/004/) | Brute Force: Credential Stuffing | Credential Access | `SSH-002` | Failure burst spread across many usernames |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Initial Access, Persistence, Privilege Escalation, Defense Evasion | `SSH-003`, `AUTH-001` | Success immediately after a failure burst; authentication outside working hours |
| [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Valid Accounts: Cloud Accounts | same | `AUTH-002` | A known account authenticating from an address it has never used |
| [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Active Scanning: Vulnerability Scanning | Reconnaissance | `WEB-001`, `WEB-003`, `ML-001` | Request breadth with high error ratio; scanner user agents and probe paths |
| [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application | Initial Access | `WEB-002` | SQL injection, path traversal, XSS and command injection payloads in path or query |

## Deliberately out of scope

| Gap | Why it is not here | What it would need |
|---|---|---|
| Endpoint telemetry (process, registry, file) | Requires a host agent and a different parser family | Sysmon/EDR export ingestion and process-tree correlation |
| Network flows | Needs packet or NetFlow capture | Zeek logs plus a flow feature extractor |
| Cloud control plane (CloudTrail, Entra ID) | Different schema and identity model | Provider-specific parsers; `AUTH-002` logic generalises well |
| Malware analysis | A separate discipline | Static and dynamic analysis tooling |
| Data exfiltration and impact | Needs egress baselines over weeks | Long-horizon volume baselines per host |
| Lateral movement | Needs internal authentication graphs | Successful-auth graph analysis across hosts |

## Notes on honesty in a portfolio

Coverage claims are easy to inflate. Two rules I applied here:

1. **A technique appears in this table only if a detector actually produces it.** `T1046` (Network Service Discovery) was removed from an early draft because nothing emitted it.
2. **The `ANOMALY` fallback is labelled as unmapped.** When the model cannot attribute a lead to a feature it understands, it says so rather than inventing a technique ID.
