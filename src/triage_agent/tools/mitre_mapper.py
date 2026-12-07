"""MITRE ATT&CK lookup tool for mapping observed behaviors to tactics and techniques."""

from __future__ import annotations

from typing import Any


MITRE_CATALOG: dict[str, dict[str, Any]] = {
    "T1110": {
        "technique_id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "keywords": ["brute", "failed", "password", "ssh", "credential", "spray"],
        "summary": "Adversaries use repeated login attempts or password spraying to gain valid credentials.",
    },
    "T1078": {
        "technique_id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "keywords": ["impossible_travel", "anomalous_login", "stolen_token", "root"],
        "summary": "Abuse of valid user or service account credentials outside normal baselines.",
    },
    "T1021": {
        "technique_id": "T1021",
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "keywords": ["lateral", "psexec", "winrm", "rdp", "smb", "ssh_pivot", "kerberos"],
        "summary": "Using valid accounts and remote administration services to move across internal hosts.",
    },
    "T1048": {
        "technique_id": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "keywords": ["exfil", "bytes_out", "dns_tunnel", "large_upload", "archive"],
        "summary": "Stealing sensitive data over unapproved outbound channels or high-volume transfers.",
    },
    "T1548": {
        "technique_id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation",
        "keywords": ["sudo", "privilege", "escalation", "iam_admin", "setuid", "policy_attach"],
        "summary": "Circumventing or abusing elevation controls such as sudoers or cloud IAM policies.",
    },
    "T1059": {
        "technique_id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "keywords": ["powershell", "encodedcommand", "bash", "reverse_shell", "curl_pipe", "certutil"],
        "summary": "Executing malicious commands via shell, PowerShell, or scripting interpreters.",
    },
    "T1071": {
        "technique_id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "keywords": ["beacon", "c2", "dga", "user_agent", "callback"],
        "summary": "Communicating with command-and-control infrastructure over HTTP/S or DNS.",
    },
    "T1046": {
        "technique_id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "keywords": ["scan", "port_sweep", "nmap", "recon", "probe"],
        "summary": "Enumerating open ports and services across target hosts.",
    },
}


def lookup_mitre_technique(query_or_id: str) -> dict[str, Any]:
    """Look up MITRE ATT&CK technique metadata by ID (e.g. T1110) or behavior keyword."""
    q = (query_or_id or "").strip()
    upper = q.upper()
    if upper in MITRE_CATALOG:
        return {"matched": True, **MITRE_CATALOG[upper]}

    q_lower = q.lower()
    matches = []
    for entry in MITRE_CATALOG.values():
        haystack = " ".join([entry["name"].lower(), entry["tactic"].lower(), *entry["keywords"]])
        if any(tok in haystack for tok in q_lower.replace("-", "_").split()):
            matches.append(
                {
                    "technique_id": entry["technique_id"],
                    "name": entry["name"],
                    "tactic": entry["tactic"],
                    "summary": entry["summary"],
                }
            )

    if matches:
        return {"matched": True, "query": q, "results": matches[:3]}

    return {"matched": False, "query": q, "results": []}
