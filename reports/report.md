# SOC Triage Report

Generated: 2026-12-25 07:21:16  
Input: `datasets/sample`  
Detection mode: rules + anomaly

## Executive summary

- Events parsed: **3,981** (800 lines rejected, 2 files)
- Findings: **13** across **10** incidents
- Critical: **2**, High: **4**

### Queue (highest risk first)

| # | Risk | Actor | Findings | First seen | Techniques |
|---|------|-------|----------|------------|------------|
| 1 | 98 (critical) | `192.0.2.77` | 2 | 2026-12-24 13:10:00 | T1078, T1110.001 |
| 2 | 83 (critical) | `203.0.113.99` | 2 | 2026-12-24 04:05:00 | T1110.001, T1110.004 |
| 3 | 75 (high) | `203.0.113.45` | 1 | 2026-12-24 02:17:00 | T1110.001 |
| 4 | 72 (high) | `198.51.100.23` | 1 | 2026-12-24 05:11:00 | T1110.001 |
| 5 | 60 (high) | `192.0.2.201` | 1 | 2026-12-24 13:45:20 | T1190 |
| 6 | 60 (high) | `192.0.2.202` | 1 | 2026-12-24 13:44:00 | T1190 |
| 7 | 55 (medium) | `198.51.100.140` | 2 | 2026-12-24 06:20:02 | T1595.002 |
| 8 | 49 (medium) | `203.0.113.180` | 1 | 2026-12-24 09:10:00 | T1110.003 |
| 9 | 40 (medium) | `192.0.2.88` | 1 | 2026-12-24 15:30:00 | T1078.004 |
| 10 | 20 (low) | `ahmed.m` | 1 | 2026-12-24 03:12:00 | T1078 |

## ATT&CK coverage

| Technique | Name | Tactic | Findings | Actors |
|---|---|---|---|---|
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | Credential Access | 4 | 4 |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | Defense Evasion, Persistence, Privilege Escalation, Initial Access | 2 | 2 |
| [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application | Initial Access | 2 | 2 |
| [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Active Scanning: Vulnerability Scanning | Reconnaissance | 2 | 1 |
| [T1110.004](https://attack.mitre.org/techniques/T1110/004/) | Brute Force: Credential Stuffing | Credential Access | 1 | 1 |
| [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Valid Accounts: Cloud Accounts | Defense Evasion, Persistence, Privilege Escalation, Initial Access | 1 | 1 |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Brute Force: Password Spraying | Credential Access | 1 | 1 |

## Incidents

### 1. `192.0.2.77` - risk 98 (critical)

Window: 2026-12-24 13:10:00 to 2026-12-24 13:18:35

**SSH-003 · Successful login after repeated failures** - T1078 Valid Accounts (severity critical, confidence 0.95, 26 events)

Account 'backup' authenticated from 192.0.2.77 after 25 failed attempts - consistent with a successful password guess.

*Recommended response:* Validate the session with the account owner, revoke active sessions and tokens, review what the account touched.

<details><summary>Evidence</summary>

```
Dec 24 13:10:00 bastion sshd[26521]: Failed password for backup from 192.0.2.77 port 33688 ssh2
Dec 24 13:10:20 bastion sshd[23010]: Failed password for backup from 192.0.2.77 port 32058 ssh2
Dec 24 13:10:40 bastion sshd[11483]: Failed password for backup from 192.0.2.77 port 34647 ssh2
Dec 24 13:11:00 bastion sshd[11528]: Failed password for backup from 192.0.2.77 port 32862 ssh2
Dec 24 13:18:35 bastion sshd[1153]: Accepted password for backup from 192.0.2.77 port 53527 ssh2
```

</details>

**SSH-001 · SSH brute force** - T1110.001 Brute Force: Password Guessing (severity high, confidence 0.90, 25 events)

25 failed SSH authentications in 10 minutes against 1 account(s): backup.

*Recommended response:* Block the source at the edge, confirm no account was compromised, force a password reset if a success followed.

<details><summary>Evidence</summary>

```
Dec 24 13:10:00 bastion sshd[26521]: Failed password for backup from 192.0.2.77 port 33688 ssh2
Dec 24 13:10:20 bastion sshd[23010]: Failed password for backup from 192.0.2.77 port 32058 ssh2
Dec 24 13:10:40 bastion sshd[11483]: Failed password for backup from 192.0.2.77 port 34647 ssh2
Dec 24 13:11:00 bastion sshd[11528]: Failed password for backup from 192.0.2.77 port 32862 ssh2
Dec 24 13:11:20 bastion sshd[17797]: Failed password for backup from 192.0.2.77 port 62961 ssh2
```

</details>

### 2. `203.0.113.99` - risk 83 (critical)

Window: 2026-12-24 04:05:00 to 2026-12-24 04:12:25

**SSH-001 · SSH brute force** - T1110.001 Brute Force: Password Guessing (severity high, confidence 0.90, 90 events)

90 failed SSH authentications in 10 minutes against 33 account(s): admin, info, test, user00, user01.

*Recommended response:* Block the source at the edge, confirm no account was compromised, force a password reset if a success followed.

<details><summary>Evidence</summary>

```
Dec 24 04:05:00 bastion sshd[28831]: Failed password for invalid user user27 from 203.0.113.99 port 54941 ssh2
Dec 24 04:05:05 bastion sshd[14088]: Failed password for invalid user user21 from 203.0.113.99 port 45787 ssh2
Dec 24 04:05:10 bastion sshd[19976]: Failed password for invalid user user00 from 203.0.113.99 port 63555 ssh2
Dec 24 04:05:15 bastion sshd[11091]: Failed password for invalid user user20 from 203.0.113.99 port 42973 ssh2
Dec 24 04:05:20 bastion sshd[22102]: Failed password for invalid user user16 from 203.0.113.99 port 55309 ssh2
```

</details>

**SSH-002 · Credential stuffing pattern** - T1110.004 Brute Force: Credential Stuffing (severity high, confidence 0.85, 90 events)

90 failed logins across 33 distinct usernames in 10 minutes from one source.

*Recommended response:* Treat as a password-reuse campaign: check which usernames exist, enable lockout or MFA, notify affected staff.

<details><summary>Evidence</summary>

```
Dec 24 04:05:00 bastion sshd[28831]: Failed password for invalid user user27 from 203.0.113.99 port 54941 ssh2
Dec 24 04:05:05 bastion sshd[14088]: Failed password for invalid user user21 from 203.0.113.99 port 45787 ssh2
Dec 24 04:05:10 bastion sshd[19976]: Failed password for invalid user user00 from 203.0.113.99 port 63555 ssh2
Dec 24 04:05:15 bastion sshd[11091]: Failed password for invalid user user20 from 203.0.113.99 port 42973 ssh2
Dec 24 04:05:20 bastion sshd[22102]: Failed password for invalid user user16 from 203.0.113.99 port 55309 ssh2
```

</details>

### 3. `203.0.113.45` - risk 75 (high)

Window: 2026-12-24 02:17:00 to 2026-12-24 02:26:56

**SSH-001 · SSH brute force** - T1110.001 Brute Force: Password Guessing (severity high, confidence 0.90, 117 events)

117 failed SSH authentications in 10 minutes against 4 account(s): admin, oracle, postgres, root.

*Recommended response:* Block the source at the edge, confirm no account was compromised, force a password reset if a success followed.

<details><summary>Evidence</summary>

```
Dec 24 02:17:00 bastion sshd[7394]: Failed password for invalid user oracle from 203.0.113.45 port 47851 ssh2
Dec 24 02:17:05 bastion sshd[17435]: Failed password for invalid user postgres from 203.0.113.45 port 50567 ssh2
Dec 24 02:17:10 bastion sshd[29435]: Failed password for invalid user postgres from 203.0.113.45 port 47065 ssh2
Dec 24 02:17:15 bastion sshd[5279]: Failed password for invalid user admin from 203.0.113.45 port 54749 ssh2
Dec 24 02:17:20 bastion sshd[13896]: Failed password for invalid user postgres from 203.0.113.45 port 42971 ssh2
```

</details>

### 4. `198.51.100.23` - risk 72 (high)

Window: 2026-12-24 05:11:00 to 2026-12-24 05:16:54

**SSH-001 · SSH brute force** - T1110.001 Brute Force: Password Guessing (severity high, confidence 0.90, 60 events)

60 failed SSH authentications in 10 minutes against 1 account(s): ubuntu.

*Recommended response:* Block the source at the edge, confirm no account was compromised, force a password reset if a success followed.

<details><summary>Evidence</summary>

```
Dec 24 05:11:00 bastion sshd[29995]: Failed password for invalid user ubuntu from 198.51.100.23 port 62319 ssh2
Dec 24 05:11:06 bastion sshd[1294]: Failed password for invalid user ubuntu from 198.51.100.23 port 32750 ssh2
Dec 24 05:11:12 bastion sshd[22223]: Failed password for invalid user ubuntu from 198.51.100.23 port 40343 ssh2
Dec 24 05:11:18 bastion sshd[8576]: Failed password for invalid user ubuntu from 198.51.100.23 port 62378 ssh2
Dec 24 05:11:24 bastion sshd[19622]: Failed password for invalid user ubuntu from 198.51.100.23 port 64559 ssh2
```

</details>

### 5. `192.0.2.201` - risk 60 (high)

Window: 2026-12-24 13:45:20 to 2026-12-24 13:46:40

**WEB-002 · Web exploitation attempt** - T1190 Exploit Public-Facing Application (severity high, confidence 0.80, 2 events)

Requests carrying exploitation payloads: SQL injection.

*Recommended response:* Inspect the payload, confirm the application did not execute it, patch or add a WAF rule for the pattern.

<details><summary>Evidence</summary>

```
192.0.2.201 - - [24/Dec/2026:13:45:20 +0200] "GET /api/v1/items?id=1;SELECT%20*%20FROM%20information_schema.tables HTTP/1.1" 500 14067 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
192.0.2.201 - - [24/Dec/2026:13:46:40 +0200] "GET /product.php?id=1%20AND%20SLEEP(5) HTTP/1.1" 500 2538 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15"
```

</details>

### 6. `192.0.2.202` - risk 60 (high)

Window: 2026-12-24 13:44:00 to 2026-12-24 13:46:00

**WEB-002 · Web exploitation attempt** - T1190 Exploit Public-Facing Application (severity high, confidence 0.80, 3 events)

Requests carrying exploitation payloads: Path traversal.

*Recommended response:* Inspect the payload, confirm the application did not execute it, patch or add a WAF rule for the pattern.

<details><summary>Evidence</summary>

```
192.0.2.202 - - [24/Dec/2026:13:44:00 +0200] "GET /download?file=../../../../etc/passwd HTTP/1.1" 500 10663 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1"
192.0.2.202 - - [24/Dec/2026:13:45:20 +0200] "GET /view?page=../../win.ini HTTP/1.1" 500 5137 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1"
192.0.2.202 - - [24/Dec/2026:13:46:00 +0200] "GET /assets/../../../etc/passwd HTTP/1.1" 500 12797 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1"
```

</details>

### 7. `198.51.100.140` - risk 55 (medium)

Window: 2026-12-24 06:20:02 to 2026-12-24 06:25:59

**WEB-001 · Automated vulnerability scanning** - T1595.002 Active Scanning: Vulnerability Scanning (severity medium, confidence 0.85, 220 events)

220 requests to 20 distinct paths in 10 minutes, 166 of them errors (75%) - enumeration behaviour.

*Recommended response:* Rate-limit and block the source, confirm nothing returned 200 on sensitive paths, no action beyond monitoring if all responses were errors.

<details><summary>Evidence</summary>

```
198.51.100.140 - - [24/Dec/2026:06:20:02 +0200] "GET /backup.zip HTTP/1.1" 403 7164 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
198.51.100.140 - - [24/Dec/2026:06:20:03 +0200] "GET /.aws/credentials HTTP/1.1" 404 8918 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
198.51.100.140 - - [24/Dec/2026:06:20:04 +0200] "GET /admin.php?id=351 HTTP/1.1" 200 23804 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
198.51.100.140 - - [24/Dec/2026:06:20:04 +0200] "GET /admin.php?id=468 HTTP/1.1" 404 19912 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
198.51.100.140 - - [24/Dec/2026:06:20:05 +0200] "GET /.aws/credentials HTTP/1.1" 200 21158 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
```

</details>

**WEB-003 · Scanner tooling signature** - T1595.002 Active Scanning: Vulnerability Scanning (severity medium, confidence 0.75, 220 events)

Requests from known offensive tooling or against high-value probe paths (nmap).

*Recommended response:* Rate-limit and block the source, confirm nothing returned 200 on sensitive paths, no action beyond monitoring if all responses were errors.

<details><summary>Evidence</summary>

```
198.51.100.140 - - [24/Dec/2026:06:20:02 +0200] "GET /backup.zip HTTP/1.1" 403 7164 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
198.51.100.140 - - [24/Dec/2026:06:20:03 +0200] "GET /.aws/credentials HTTP/1.1" 404 8918 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
198.51.100.140 - - [24/Dec/2026:06:20:04 +0200] "GET /admin.php?id=351 HTTP/1.1" 200 23804 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
198.51.100.140 - - [24/Dec/2026:06:20:04 +0200] "GET /admin.php?id=468 HTTP/1.1" 404 19912 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
198.51.100.140 - - [24/Dec/2026:06:20:05 +0200] "GET /.aws/credentials HTTP/1.1" 200 21158 "-" "Mozilla/5.0 (compatible; Nmap Scripting Engine)"
```

</details>

### 8. `203.0.113.180` - risk 49 (medium)

Window: 2026-12-24 09:10:00 to 2026-12-24 18:07:00

**ML-001 · Behavioural outlier: probable password spraying** - T1110.003 Brute Force: Password Spraying (severity medium, confidence 0.52, 45 events)

Source 203.0.113.180 (45 events) is 8.8 robust deviations from the baseline on 'fail_ratio' (1.00 vs median 0.07). No deterministic rule explained this activity - analyst review required.

<details><summary>Evidence</summary>

```
Dec 24 09:10:00 bastion sshd[28910]: Failed password for invalid user staff03 from 203.0.113.180 port 49905 ssh2
Dec 24 09:40:00 bastion sshd[29961]: Failed password for invalid user staff06 from 203.0.113.180 port 63827 ssh2
Dec 24 09:41:00 bastion sshd[27203]: Failed password for invalid user staff05 from 203.0.113.180 port 53126 ssh2
Dec 24 10:14:00 bastion sshd[28068]: Failed password for invalid user staff02 from 203.0.113.180 port 42045 ssh2
Dec 24 10:16:00 bastion sshd[13984]: Failed password for invalid user staff01 from 203.0.113.180 port 59792 ssh2
```

</details>

### 9. `192.0.2.88` - risk 40 (medium)

Window: 2026-12-24 15:30:00 to 2026-12-24 15:30:00

**AUTH-002 · Known account, new source address** - T1078.004 Valid Accounts: Cloud Accounts (severity medium, confidence 0.60, 1 events)

'sara.h' authenticated from 192.0.2.88, an address not seen in the previous 4 successful logins for this account.

*Recommended response:* Confirm the new address with the account owner before assuming compromise; check MFA enrollment history.

<details><summary>Evidence</summary>

```
Dec 24 15:30:00 web01 sshd[8197]: Accepted password for sara.h from 192.0.2.88 port 49228 ssh2
```

</details>

### 10. `ahmed.m` - risk 20 (low)

Window: 2026-12-24 03:12:00 to 2026-12-24 03:12:00

**AUTH-001 · Off-hours authentication** - T1078 Valid Accounts (severity low, confidence 0.50, 1 events)

1 successful authentication(s) outside working hours (06:00-23:00).

*Recommended response:* Validate the session with the account owner, revoke active sessions and tokens, review what the account touched.

<details><summary>Evidence</summary>

```
Dec 24 03:12:00 bastion sshd[7684]: Accepted password for ahmed.m from 198.51.100.55 port 35003 ssh2
```

</details>

