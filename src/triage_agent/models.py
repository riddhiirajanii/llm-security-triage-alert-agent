"""Pydantic schemas for raw log events, tool traces, and prioritized alerts."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Alert severity levels ordered from highest to lowest urgency."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ThreatCategory(str, Enum):
    """Canonical security threat categories for triaged events."""

    BRUTE_FORCE = "BRUTE_FORCE"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    COMMAND_EXECUTION = "COMMAND_EXECUTION"
    MALWARE_BEACON = "MALWARE_BEACON"
    RECONNAISSANCE = "RECONNAISSANCE"
    BENIGN = "BENIGN"


class LogEvent(BaseModel):
    """Normalized security telemetry log event consumed from Kafka."""

    event_id: str = Field(default_factory=lambda: f"evt-{uuid4().hex[:12]}")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_type: str = Field(
        description="Telemetry source: auth, firewall, edr, cloud_iam, dns_proxy"
    )
    src_ip: str = Field(default="0.0.0.0")
    dst_ip: str | None = Field(default=None)
    dst_port: int | None = Field(default=None)
    user: str | None = Field(default=None)
    host: str = Field(default="unknown-host")
    action: str = Field(default="unknown")
    status: str = Field(default="unknown")
    process: str | None = Field(default=None)
    command_line: str | None = Field(default=None)
    bytes_out: int = Field(default=0, ge=0)
    uri: str | None = Field(default=None)
    user_agent: str | None = Field(default=None)
    raw_message: str = Field(default="")
    metadata: dict[str, Any] = Field(default_factory=dict)


class ToolCallTrace(BaseModel):
    """Audit trace of a single tool invocation performed by the LLM agent."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    result: dict[str, Any] = Field(default_factory=dict)
    duration_ms: float = Field(default=0.0, ge=0.0)
    success: bool = True


class TokenUsage(BaseModel):
    """Token consumption accounting for an LLM triage decision."""

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class LLMClassificationOutput(BaseModel):
    """Structured output returned by the LLM after tool-assisted investigation."""

    is_suspicious: bool
    priority_score: int = Field(ge=0, le=100)
    severity: Severity
    category: ThreatCategory
    confidence: float = Field(ge=0.0, le=1.0)
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    explanation: str
    evidence: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)


class PrioritizedAlert(BaseModel):
    """Enriched, prioritized, and explained alert produced to Kafka."""

    alert_id: str = Field(default_factory=lambda: f"alt-{uuid4().hex[:12]}")
    event_id: str
    event_timestamp: datetime
    triaged_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_type: str
    host: str
    src_ip: str
    user: str | None = None
    is_suspicious: bool
    priority_score: int = Field(ge=0, le=100)
    severity: Severity
    category: ThreatCategory
    confidence: float = Field(ge=0.0, le=1.0)
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    explanation: str
    evidence: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    tool_calls: list[ToolCallTrace] = Field(default_factory=list)
    provider: str
    model: str
    token_usage: TokenUsage
    estimated_cost_usd: float = Field(ge=0.0)
    triage_latency_ms: float = Field(ge=0.0)


class LabeledLogEvent(BaseModel):
    """Ground-truth labeled log event used for precision/recall evaluation."""

    event: LogEvent
    expected_suspicious: bool
    expected_category: ThreatCategory
    expected_min_severity: Severity = Severity.INFO
    scenario_tag: str = "general"
