"""Application configuration via environment variables and .env files."""

from __future__ import annotations

from typing import Literal
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the Kafka security alert triage agent."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Kafka settings
    kafka_bootstrap_servers: str = Field(default="localhost:9092")
    kafka_input_topic: str = Field(default="security.logs.raw")
    kafka_output_topic: str = Field(default="security.alerts.triaged")
    kafka_dlq_topic: str = Field(default="security.alerts.dlq")
    kafka_group_id: str = Field(default="security-triage-agent-v1")
    kafka_auto_offset_reset: str = Field(default="earliest")

    # LLM provider settings
    llm_provider: Literal["gemini", "openai", "mock"] = Field(default="mock")
    llm_model: str = Field(default="gemini-4-hydrogen")
    gemini_api_key: str | None = Field(default=None)
    openai_api_key: str | None = Field(default=None)
    openai_base_url: str | None = Field(default=None)

    # Pricing rates (USD per 1M tokens) used for cost-per-1k-events reporting
    llm_input_cost_per_1m_usd: float = Field(default=0.30, ge=0.0)
    llm_output_cost_per_1m_usd: float = Field(default=1.20, ge=0.0)
    max_tool_rounds: int = Field(default=4, ge=1, le=10)

    # Observability
    prometheus_port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = Field(default="INFO")
    correlation_window_minutes: int = Field(default=15, ge=1, le=1440)
    emit_benign_alerts: bool = Field(
        default=True,
        description="Whether to also emit low-priority triage records for benign events.",
    )
