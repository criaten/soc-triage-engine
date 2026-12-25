"""MITRE ATT&CK technique metadata used across detections and reports."""

from __future__ import annotations

# Technique ID -> (name, tactic, url)
TECHNIQUES: dict[str, tuple[str, str, str]] = {
    "T1110.001": (
        "Brute Force: Password Guessing",
        "Credential Access",
        "https://attack.mitre.org/techniques/T1110/001/",
    ),
    "T1110.003": (
        "Brute Force: Password Spraying",
        "Credential Access",
        "https://attack.mitre.org/techniques/T1110/003/",
    ),
    "T1110.004": (
        "Brute Force: Credential Stuffing",
        "Credential Access",
        "https://attack.mitre.org/techniques/T1110/004/",
    ),
    "T1078": (
        "Valid Accounts",
        "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
        "https://attack.mitre.org/techniques/T1078/",
    ),
    "T1078.004": (
        "Valid Accounts: Cloud Accounts",
        "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
        "https://attack.mitre.org/techniques/T1078/004/",
    ),
    "T1595.002": (
        "Active Scanning: Vulnerability Scanning",
        "Reconnaissance",
        "https://attack.mitre.org/techniques/T1595/002/",
    ),
    "T1190": (
        "Exploit Public-Facing Application",
        "Initial Access",
        "https://attack.mitre.org/techniques/T1190/",
    ),
    "T1046": (
        "Network Service Discovery",
        "Discovery",
        "https://attack.mitre.org/techniques/T1046/",
    ),
    "ANOMALY": (
        "Behavioural anomaly (unclassified)",
        "Unmapped",
        "https://attack.mitre.org/",
    ),
    "T1110": (
        "Brute Force",
        "Credential Access",
        "https://attack.mitre.org/techniques/T1110/",
    ),
}


def describe(technique_id: str) -> tuple[str, str, str]:
    """Return (name, tactic, url) for a technique, with a safe fallback."""
    return TECHNIQUES.get(
        technique_id,
        ("Unmapped behaviour", "Unmapped", "https://attack.mitre.org/"),
    )
