"""Deterministic tool-using LLM simulator for offline testing and benchmarking."""

from __future__ import annotations

import json
import re
from typing import Any

from triage_agent.llm.base import SYSTEM_PROMPT, LLMBackend, TriageOutcome
from triage_agent.models import (
    LLMClassificationOutput,
    LogEvent,
    Severity,
    ThreatCategory,
    TokenUsage,
    ToolCallTrace,
)
from triage_agent.tools.registry import ToolRegistry


SUSPICIOUS_CMD_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"powershell.*-(enc|encodedcommand)", re.IGNORECASE), "Encoded PowerShell execution"),
    (re.compile(r"(bash\s+-i|nc\s+-e|/dev/tcp/|socat\s+exec)", re.IGNORECASE), "Interactive reverse shell"),
    (re.compile(r"(curl|wget).*\|\s*(sh|bash)", re.IGNORECASE), "Remote script piped to shell"),
    (re.compile(r"(certutil\s+-urlcache|bitsadmin|mimikatz|sekurlsa)", re.IGNORECASE), "Credential/LOLBin abuse"),
]

PRIVESC_CMD_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(chmod\s+\+s|/etc/sudoers|usermod\s+-aG\s+sudo|visudo)", re.IGNORECASE), "Local privilege escalation command"),
]

PRIVESC_ACTIONS = {
    "iam_attach_admin_policy",
    "sudo_nopasswd_edit",
    "token_impersonation",
    "role_escalation",
    "add_ssh_authorized_key",
}

LATERAL_ACTIONS = {
    "psexec_remote",
    "wmi_exec",
    "winrm_session",
    "smb_admin_share",
    "ssh_pivot",
    "kerberos_tgs_request",
}

EXFIL_ACTIONS = {
    "large_outbound_transfer",
    "dns_txt_exfil",
    "s3_external_sync",
    "archive_upload",
}


def _estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


class MockToolUseLLMBackend(LLMBackend):
    """Multi-step tool-calling triage agent that exercises all enrichment tools without external APIs."""

    provider_name = "mock"

    def __init__(self, model: str = "mock-tool-agent-v1", max_tool_rounds: int = 4) -> None:
        super().__init__(model=model, max_tool_rounds=max_tool_rounds)

    def triage(self, event: LogEvent, registry: ToolRegistry) -> TriageOutcome:
        traces: list[ToolCallTrace] = []
        input_tokens = _estimate_tokens(SYSTEM_PROMPT + event.model_dump_json())

        # Step 1: Threat-intel, asset, identity, and history correlation tool calls
        ip_rep = self._call(registry, traces, "lookup_ip_reputation", {"ip": event.src_ip})
        host_ctx = self._call(registry, traces, "get_host_context", {"host": event.host})

        user_ctx: dict[str, Any] = {}
        if event.user:
            user_ctx = self._call(registry, traces, "get_user_context", {"user": event.user})

        history = self._call(
            registry,
            traces,
            "query_recent_events",
            {"src_ip": event.src_ip, "user": event.user, "window_minutes": 15},
        )

        domain_ioc: dict[str, Any] = {}
        if event.uri:
            domain_ioc = self._call(
                registry, traces, "check_domain_ioc", {"domain_or_uri": event.uri}
            )

        dst_ip_rep: dict[str, Any] = {}
        if event.dst_ip and event.dst_ip != event.src_ip:
            dst_ip_rep = self._call(
                registry, traces, "lookup_ip_reputation", {"ip": event.dst_ip}
            )

        # Step 2: Classify & score using enriched tool evidence
        category, score, evidence = self._analyze(
            event=event,
            ip_rep=ip_rep,
            dst_ip_rep=dst_ip_rep,
            host_ctx=host_ctx,
            user_ctx=user_ctx,
            history=history,
            domain_ioc=domain_ioc,
        )

        is_suspicious = category != ThreatCategory.BENIGN and score >= 45
        severity = self._score_to_severity(score, is_suspicious)

        # Step 3: Look up MITRE ATT&CK technique when suspicious
        mitre_tactics: list[str] = []
        mitre_techniques: list[str] = []
        if is_suspicious:
            mitre_query = self._category_to_mitre_id(category)
            mitre_res = self._call(
                registry, traces, "lookup_mitre_technique", {"query_or_id": mitre_query}
            )
            if mitre_res.get("matched") and "technique_id" in mitre_res:
                mitre_techniques.append(f"{mitre_res['technique_id']} ({mitre_res['name']})")
                mitre_tactics.append(mitre_res["tactic"])

        explanation = self._build_explanation(
            event=event,
            category=category,
            is_suspicious=is_suspicious,
            severity=severity,
            score=score,
            host_ctx=host_ctx,
            evidence=evidence,
        )
        actions = self._recommended_actions(category, event, is_suspicious)

        classification = LLMClassificationOutput(
            is_suspicious=is_suspicious,
            priority_score=score,
            severity=severity,
            category=category,
            confidence=self._confidence(score, is_suspicious),
            mitre_tactics=mitre_tactics,
            mitre_techniques=mitre_techniques,
            explanation=explanation,
            evidence=evidence,
            recommended_actions=actions,
        )

        tool_payload_tokens = sum(_estimate_tokens(json.dumps(t.result)) for t in traces)
        output_tokens = _estimate_tokens(classification.model_dump_json()) + len(traces) * 18
        total_input_tokens = input_tokens + tool_payload_tokens

        return TriageOutcome(
            classification=classification,
            tool_calls=traces,
            token_usage=TokenUsage(
                input_tokens=total_input_tokens,
                output_tokens=output_tokens,
            ),
            provider=self.provider_name,
            model=self.model,
        )

    @staticmethod
    def _call(
        registry: ToolRegistry,
        traces: list[ToolCallTrace],
        name: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        trace = registry.execute(name, arguments)
        traces.append(trace)
        return trace.result

    @staticmethod
    def _analyze(
        *,
        event: LogEvent,
        ip_rep: dict[str, Any],
        dst_ip_rep: dict[str, Any],
        host_ctx: dict[str, Any],
        user_ctx: dict[str, Any],
        history: dict[str, Any],
        domain_ioc: dict[str, Any],
    ) -> tuple[ThreatCategory, int, list[str]]:
        evidence: list[str] = []
        scores: dict[ThreatCategory, int] = {}

        src_rep_label = ip_rep.get("reputation", "unknown")
        dst_rep_label = dst_ip_rep.get("reputation", "unknown")
        domain_rep_label = domain_ioc.get("reputation", "unknown")
        criticality = host_ctx.get("criticality", "medium")
        crit_bonus = 12 if criticality == "critical" else (6 if criticality == "high" else 0)

        # Allowlisted operational infrastructure suppression (prevents false positives)
        if src_rep_label == "benign_internal":
            role = ip_rep.get("role", "")
            if role == "authorized_nessus_scanner" and event.action in {"port_scan", "vuln_probe", "tcp_connect"}:
                evidence.append(f"Source {event.src_ip} is an authorized vulnerability scanner ({role}).")
                return ThreatCategory.BENIGN, 12, evidence
            if role == "backup_orchestrator" and (
                event.user == "svc-backup" or domain_rep_label == "benign_trusted" or dst_rep_label == "benign_cloud"
            ):
                evidence.append(f"Scheduled backup transfer by {event.user or 'backup_orchestrator'} to trusted target.")
                return ThreatCategory.BENIGN, 10, evidence
            if role == "ci_cd_runner" and domain_rep_label == "benign_trusted":
                evidence.append(f"Authorized CI/CD runner {event.src_ip} fetching from trusted domain.")
                return ThreatCategory.BENIGN, 8, evidence

        # 1. Command Execution / LOLBins
        cmd = event.command_line or ""
        for pattern, desc in SUSPICIOUS_CMD_PATTERNS:
            if pattern.search(cmd):
                base = 78 + crit_bonus
                scores[ThreatCategory.COMMAND_EXECUTION] = max(
                    scores.get(ThreatCategory.COMMAND_EXECUTION, 0), base
                )
                evidence.append(f"{desc} observed in command_line on {event.host}.")

        # 2. Privilege Escalation
        privesc_cmd_hit = any(pattern.search(cmd) for pattern, _ in PRIVESC_CMD_PATTERNS)
        if event.action in PRIVESC_ACTIONS or privesc_cmd_hit or (
            event.user == "root"
            and event.action in {"ssh_login", "auth_login"}
            and event.status == "success"
            and not user_ctx.get("interactive_login_allowed", True)
        ):
            base = 78 + crit_bonus + (10 if src_rep_label == "malicious" else 0)
            scores[ThreatCategory.PRIVILEGE_ESCALATION] = max(
                scores.get(ThreatCategory.PRIVILEGE_ESCALATION, 0), base
            )
            evidence.append(
                f"Privilege escalation or prohibited root/admin elevation ({event.action}) by {event.user}."
            )

        # 3. Data Exfiltration
        is_trusted_dest = domain_rep_label == "benign_trusted" or dst_rep_label == "benign_cloud"
        if not is_trusted_dest and (
            event.action in EXFIL_ACTIONS
            or event.bytes_out >= 50_000_000
            or (
                history.get("total_bytes_out", 0) >= 80_000_000
                and domain_rep_label in {"malicious", "suspicious"}
            )
            or domain_ioc.get("category") == "data_exfiltration"
        ):
            base = 72 + crit_bonus
            if domain_rep_label in {"malicious", "suspicious"} or dst_rep_label == "malicious":
                base += 14
            scores[ThreatCategory.DATA_EXFILTRATION] = max(
                scores.get(ThreatCategory.DATA_EXFILTRATION, 0), base
            )
            evidence.append(
                f"High-volume outbound transfer ({event.bytes_out:,} bytes) to untrusted destination {event.uri or event.dst_ip}."
            )

        # 4. Malware C2 Beacon
        if domain_rep_label == "malicious" or dst_rep_label == "malicious" or (
            event.action in {"dns_query", "http_beacon", "c2_callback"}
            and domain_rep_label == "suspicious"
        ):
            if ThreatCategory.DATA_EXFILTRATION not in scores:
                base = 74 + crit_bonus
                scores[ThreatCategory.MALWARE_BEACON] = max(
                    scores.get(ThreatCategory.MALWARE_BEACON, 0), base
                )
                evidence.append(
                    f"Communication with flagged C2/DGA indicator ({event.uri or event.dst_ip})."
                )

        # 5. Lateral Movement
        expected_hosts = set(user_ctx.get("expected_hosts", []))
        if event.action in LATERAL_ACTIONS or (
            ip_rep.get("is_private")
            and history.get("distinct_hosts", 0) >= 3
            and event.action in {"ssh_login", "smb_connect", "rdp_login", "winrm_session"}
            and event.status == "success"
            and event.host not in expected_hosts
        ):
            if event.user != "sre.oncall" or event.action in LATERAL_ACTIONS:
                base = 68 + crit_bonus
                scores[ThreatCategory.LATERAL_MOVEMENT] = max(
                    scores.get(ThreatCategory.LATERAL_MOVEMENT, 0), base
                )
                evidence.append(
                    f"Lateral movement behavior ({event.action}) from {event.src_ip} across {history.get('distinct_hosts', 1)} host(s)."
                )

        # 6. Brute Force / Credential Access
        failed_burst = history.get("failed_auth_count", 0)
        if (
            (event.action in {"ssh_login", "auth_login", "iam_login"} and event.status in {"failed", "denied"})
            and (failed_burst >= 4 or src_rep_label == "malicious")
        ) or event.action == "password_spray":
            base = 64 + crit_bonus + (14 if src_rep_label == "malicious" else 0)
            if failed_burst >= 6:
                base += 8
            scores[ThreatCategory.BRUTE_FORCE] = max(
                scores.get(ThreatCategory.BRUTE_FORCE, 0), base
            )
            evidence.append(
                f"Credential attack: {failed_burst} recent failed auths from {event.src_ip} (TI={src_rep_label})."
            )

        # 7. Reconnaissance / Port Scan
        if event.action in {"port_scan", "port_sweep", "service_enum"} or (
            history.get("distinct_dst_ports", 0) >= 5 and src_rep_label != "benign_internal"
        ):
            base = 56 + (15 if src_rep_label in {"malicious", "suspicious"} else 0) + (crit_bonus // 2)
            scores[ThreatCategory.RECONNAISSANCE] = max(
                scores.get(ThreatCategory.RECONNAISSANCE, 0), base
            )
            evidence.append(
                f"Network reconnaissance across {history.get('distinct_dst_ports', 1)} distinct ports from {event.src_ip}."
            )

        if not scores:
            evidence.append(
                f"Routine {event.source_type} event ({event.action}:{event.status}) with no malicious IOC or correlation spike."
            )
            return ThreatCategory.BENIGN, 15, evidence

        best_cat = max(scores, key=lambda c: scores[c])
        best_score = min(100, scores[best_cat])
        return best_cat, best_score, evidence

    @staticmethod
    def _score_to_severity(score: int, is_suspicious: bool) -> Severity:
        if not is_suspicious:
            return Severity.INFO if score < 25 else Severity.LOW
        if score >= 88:
            return Severity.CRITICAL
        if score >= 72:
            return Severity.HIGH
        if score >= 52:
            return Severity.MEDIUM
        return Severity.LOW

    @staticmethod
    def _confidence(score: int, is_suspicious: bool) -> float:
        if is_suspicious:
            return round(min(0.99, 0.65 + (score / 300.0)), 2)
        return round(max(0.75, 0.96 - (score / 150.0)), 2)

    @staticmethod
    def _category_to_mitre_id(category: ThreatCategory) -> str:
        return {
            ThreatCategory.BRUTE_FORCE: "T1110",
            ThreatCategory.LATERAL_MOVEMENT: "T1021",
            ThreatCategory.DATA_EXFILTRATION: "T1048",
            ThreatCategory.PRIVILEGE_ESCALATION: "T1548",
            ThreatCategory.COMMAND_EXECUTION: "T1059",
            ThreatCategory.MALWARE_BEACON: "T1071",
            ThreatCategory.RECONNAISSANCE: "T1046",
            ThreatCategory.BENIGN: "T1078",
        }[category]

    @staticmethod
    def _build_explanation(
        *,
        event: LogEvent,
        category: ThreatCategory,
        is_suspicious: bool,
        severity: Severity,
        score: int,
        host_ctx: dict[str, Any],
        evidence: list[str],
    ) -> str:
        env = host_ctx.get("environment", "unknown")
        crit = host_ctx.get("criticality", "medium")
        if not is_suspicious:
            return (
                f"Classified as BENIGN ({severity.value}, priority {score}/100) for {event.host} "
                f"[{env}/{crit}]. {evidence[0]}"
            )
        joined = " ".join(evidence[:2])
        return (
            f"Detected {category.value} ({severity.value}, priority {score}/100) targeting {event.host} "
            f"[{env}, criticality={crit}] from {event.src_ip}. {joined}"
        )

    @staticmethod
    def _recommended_actions(
        category: ThreatCategory, event: LogEvent, is_suspicious: bool
    ) -> list[str]:
        if not is_suspicious:
            return ["No incident action required; retain in audit index."]
        mapping = {
            ThreatCategory.BRUTE_FORCE: [
                f"Block source IP {event.src_ip} at perimeter/WAF.",
                f"Verify account lockouts and MFA status for {event.user or 'targeted accounts'}.",
            ],
            ThreatCategory.LATERAL_MOVEMENT: [
                f"Isolate source/target host {event.host} and revoke active Kerberos/SSH sessions.",
                f"Audit credential usage for {event.user or 'involved principal'}.",
            ],
            ThreatCategory.DATA_EXFILTRATION: [
                f"Egress-block destination {event.uri or event.dst_ip} immediately.",
                f"Snapshot {event.host} and inspect outbound data staging paths.",
            ],
            ThreatCategory.PRIVILEGE_ESCALATION: [
                f"Revoke elevated privileges/tokens for {event.user or 'subject'} on {event.host}.",
                "Audit sudoers, IAM policy attachments, and recent session logs.",
            ],
            ThreatCategory.COMMAND_EXECUTION: [
                f"Quarantine {event.host} via EDR and terminate suspicious child processes.",
                "Capture process tree and memory dump for forensic analysis.",
            ],
            ThreatCategory.MALWARE_BEACON: [
                f"Sinkhole/block C2 indicator {event.uri or event.dst_ip}.",
                f"Run full EDR malware scan on {event.host}.",
            ],
            ThreatCategory.RECONNAISSANCE: [
                f"Rate-limit or drop scanning traffic from {event.src_ip}.",
                "Review exposed services and firewall ACLs on targeted subnet.",
            ],
        }
        return mapping.get(category, ["Escalate to Tier-2 SOC analyst for manual review."])
