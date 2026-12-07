"""Base abstractions, prompts, JSON schemas, and cost calculation for LLM triage."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from triage_agent.config import Settings
from triage_agent.models import LLMClassificationOutput, LogEvent, TokenUsage, ToolCallTrace
from triage_agent.tools.registry import ToolRegistry


SYSTEM_PROMPT = """You are a Tier-2 SOC Security Alert Triage Agent.
Your job is to inspect a normalized security log event, investigate it using the provided enrichment tools, and return a prioritized, explained alert classification.

Investigation workflow:
1. Check IP reputation (`lookup_ip_reputation`) for the source IP (and destination IP if external).
2. Check host criticality (`get_host_context`) and user role/policy (`get_user_context`) when a user is present.
3. Correlate recent activity (`query_recent_events`) to detect brute-force bursts, port scanning, or lateral movement.
4. If a URI or domain is present, check domain IOCs (`check_domain_ioc`).
5. If suspicious, look up the matching MITRE ATT&CK technique (`lookup_mitre_technique`).

Rules:
- Avoid false positives on authorized scanners (e.g., `authorized_nessus_scanner`), scheduled service-account backups (`svc-backup` on allowed hosts/destinations), or normal CI/CD package fetches.
- Escalate `priority_score` (0-100) and `severity` when production/critical assets (`prod-db-01`, `prod-auth-01`, `dc-01.corp.local`), malicious threat intel, or high-velocity bursts are involved.
- Output valid JSON matching the requested schema with clear, concrete `explanation`, `evidence`, and `recommended_actions`.
"""

CLASSIFICATION_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "is_suspicious": {"type": "boolean"},
        "priority_score": {"type": "integer", "minimum": 0, "maximum": 100},
        "severity": {
            "type": "string",
            "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        },
        "category": {
            "type": "string",
            "enum": [
                "BRUTE_FORCE",
                "LATERAL_MOVEMENT",
                "DATA_EXFILTRATION",
                "PRIVILEGE_ESCALATION",
                "COMMAND_EXECUTION",
                "MALWARE_BEACON",
                "RECONNAISSANCE",
                "BENIGN",
            ],
        },
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "mitre_tactics": {"type": "array", "items": {"type": "string"}},
        "mitre_techniques": {"type": "array", "items": {"type": "string"}},
        "explanation": {"type": "string"},
        "evidence": {"type": "array", "items": {"type": "string"}},
        "recommended_actions": {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "is_suspicious",
        "priority_score",
        "severity",
        "category",
        "confidence",
        "mitre_tactics",
        "mitre_techniques",
        "explanation",
        "evidence",
        "recommended_actions",
    ],
}


@dataclass
class TriageOutcome:
    """Result returned by an LLMBackend after completing tool use and classification."""

    classification: LLMClassificationOutput
    tool_calls: list[ToolCallTrace]
    token_usage: TokenUsage
    provider: str
    model: str


class CostCalculator:
    """Computes USD cost from token counts using configured per-1M token rates."""

    def __init__(self, input_cost_per_1m: float, output_cost_per_1m: float) -> None:
        self.input_cost_per_1m = input_cost_per_1m
        self.output_cost_per_1m = output_cost_per_1m

    def compute_usd(self, usage: TokenUsage) -> float:
        cost = (
            (usage.input_tokens / 1_000_000.0) * self.input_cost_per_1m
            + (usage.output_tokens / 1_000_000.0) * self.output_cost_per_1m
        )
        return round(cost, 8)


class LLMBackend(ABC):
    """Abstract interface for tool-using security triage LLM providers."""

    provider_name: str

    def __init__(self, model: str, max_tool_rounds: int = 4) -> None:
        self.model = model
        self.max_tool_rounds = max_tool_rounds

    @abstractmethod
    def triage(self, event: LogEvent, registry: ToolRegistry) -> TriageOutcome:
        """Investigate and classify a normalized log event using registered tools."""


def build_llm_backend(settings: Settings) -> LLMBackend:
    """Factory that constructs the configured LLMBackend."""
    if settings.llm_provider == "gemini":
        from triage_agent.llm.gemini_backend import GeminiToolBackend

        return GeminiToolBackend(
            model=settings.llm_model,
            api_key=settings.gemini_api_key,
            max_tool_rounds=settings.max_tool_rounds,
        )
    if settings.llm_provider == "openai":
        from triage_agent.llm.openai_backend import OpenAIToolBackend

        return OpenAIToolBackend(
            model=settings.llm_model,
            api_key=settings.openai_api_key,
            base_url=settings.openai_base_url,
            max_tool_rounds=settings.max_tool_rounds,
        )

    from triage_agent.llm.mock_backend import MockToolUseLLMBackend

    return MockToolUseLLMBackend(
        model=settings.llm_model,
        max_tool_rounds=settings.max_tool_rounds,
    )
