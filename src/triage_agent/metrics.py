"""Prometheus metrics registry and HTTP exporter for the triage agent."""

from __future__ import annotations

import threading
from typing import Optional

from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    REGISTRY,
    start_http_server,
)


class TriageMetrics:
    """Encapsulates Prometheus metrics for Kafka ingestion, LLM triage, tools, and eval."""

    def __init__(self, registry: Optional[CollectorRegistry] = None) -> None:
        self.registry = registry or REGISTRY

        self.events_consumed_total = Counter(
            "triage_events_consumed_total",
            "Total raw security log events consumed from Kafka",
            labelnames=["source_type"],
            registry=self.registry,
        )
        self.alerts_produced_total = Counter(
            "triage_alerts_produced_total",
            "Total prioritized alerts produced to Kafka",
            labelnames=["severity", "category", "is_suspicious"],
            registry=self.registry,
        )
        self.errors_total = Counter(
            "triage_errors_total",
            "Total errors encountered during log consumption or LLM triage",
            labelnames=["stage"],
            registry=self.registry,
        )
        self.triage_latency_seconds = Histogram(
            "triage_latency_seconds",
            "End-to-end event triage latency in seconds",
            labelnames=["provider"],
            buckets=(0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
            registry=self.registry,
        )
        self.priority_score = Histogram(
            "triage_priority_score",
            "Distribution of alert priority scores (0-100)",
            buckets=(10, 25, 40, 55, 70, 80, 90, 95, 100),
            registry=self.registry,
        )
        self.tool_calls_total = Counter(
            "triage_tool_calls_total",
            "Total LLM tool invocations by tool name and status",
            labelnames=["tool_name", "status"],
            registry=self.registry,
        )
        self.tool_latency_seconds = Histogram(
            "triage_tool_latency_seconds",
            "Latency of individual security enrichment tool calls",
            labelnames=["tool_name"],
            buckets=(0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5),
            registry=self.registry,
        )
        self.llm_tokens_total = Counter(
            "triage_llm_tokens_total",
            "Total LLM tokens consumed by provider and token type",
            labelnames=["provider", "token_type"],
            registry=self.registry,
        )
        self.llm_cost_usd_total = Counter(
            "triage_llm_cost_usd_total",
            "Cumulative estimated LLM API cost in USD",
            labelnames=["provider"],
            registry=self.registry,
        )
        self.cost_per_1k_events_usd = Gauge(
            "triage_cost_per_1k_events_usd",
            "Rolling estimated USD cost per 1,000 triaged events",
            labelnames=["provider"],
            registry=self.registry,
        )

        # Evaluation benchmark gauges (populated by eval runner or live feedback)
        self.eval_precision = Gauge(
            "triage_eval_precision",
            "Evaluated binary suspicion precision (0-1)",
            registry=self.registry,
        )
        self.eval_recall = Gauge(
            "triage_eval_recall",
            "Evaluated binary suspicion recall (0-1)",
            registry=self.registry,
        )
        self.eval_f1 = Gauge(
            "triage_eval_f1",
            "Evaluated binary suspicion F1 score (0-1)",
            registry=self.registry,
        )
        self.eval_latency_p95_ms = Gauge(
            "triage_eval_latency_p95_ms",
            "Evaluated p95 triage latency in milliseconds",
            registry=self.registry,
        )

        self._lock = threading.Lock()
        self._event_counts: dict[str, int] = {}
        self._cost_totals: dict[str, float] = {}

    def record_event_consumed(self, source_type: str) -> None:
        self.events_consumed_total.labels(source_type=source_type).inc()

    def record_error(self, stage: str) -> None:
        self.errors_total.labels(stage=stage).inc()

    def record_tool_call(self, tool_name: str, duration_seconds: float, success: bool) -> None:
        status = "success" if success else "error"
        self.tool_calls_total.labels(tool_name=tool_name, status=status).inc()
        self.tool_latency_seconds.labels(tool_name=tool_name).observe(duration_seconds)

    def record_triage_result(
        self,
        *,
        provider: str,
        severity: str,
        category: str,
        is_suspicious: bool,
        priority_score: int,
        latency_seconds: float,
        input_tokens: int,
        output_tokens: int,
        cost_usd: float,
    ) -> None:
        self.alerts_produced_total.labels(
            severity=severity,
            category=category,
            is_suspicious=str(is_suspicious).lower(),
        ).inc()
        self.triage_latency_seconds.labels(provider=provider).observe(latency_seconds)
        self.priority_score.observe(priority_score)
        self.llm_tokens_total.labels(provider=provider, token_type="input").inc(input_tokens)
        self.llm_tokens_total.labels(provider=provider, token_type="output").inc(output_tokens)
        self.llm_cost_usd_total.labels(provider=provider).inc(cost_usd)

        with self._lock:
            self._event_counts[provider] = self._event_counts.get(provider, 0) + 1
            self._cost_totals[provider] = self._cost_totals.get(provider, 0.0) + cost_usd
            count = self._event_counts[provider]
            total_cost = self._cost_totals[provider]
            self.cost_per_1k_events_usd.labels(provider=provider).set(
                (total_cost / count) * 1000.0
            )

    def record_evaluation_summary(
        self,
        *,
        precision: float,
        recall: float,
        f1: float,
        p95_latency_ms: float,
    ) -> None:
        self.eval_precision.set(precision)
        self.eval_recall.set(recall)
        self.eval_f1.set(f1)
        self.eval_latency_p95_ms.set(p95_latency_ms)


def start_metrics_server(port: int, registry: Optional[CollectorRegistry] = None) -> None:
    """Start Prometheus HTTP /metrics endpoint in a daemon thread."""
    start_http_server(port=port, registry=registry or REGISTRY)
