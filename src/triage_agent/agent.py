"""Core Kafka-consuming Security Alert Triage Agent."""

from __future__ import annotations

import json
import logging
import signal
import time
from typing import Callable

from pydantic import ValidationError

from triage_agent.config import Settings
from triage_agent.kafka_io import AlertProducer, EventConsumer
from triage_agent.llm.base import CostCalculator, LLMBackend, build_llm_backend
from triage_agent.metrics import TriageMetrics
from triage_agent.models import LogEvent, PrioritizedAlert
from triage_agent.tools import HistoryCorrelator, ToolRegistry

logger = logging.getLogger(__name__)


class SecurityTriageAgent:
    """Consumes raw log events, runs tool-using LLM triage, and produces prioritized alerts."""

    def __init__(
        self,
        settings: Settings,
        llm_backend: LLMBackend | None = None,
        metrics: TriageMetrics | None = None,
        correlator: HistoryCorrelator | None = None,
    ) -> None:
        self.settings = settings
        self.metrics = metrics or TriageMetrics()
        self.correlator = correlator or HistoryCorrelator(
            window_minutes=settings.correlation_window_minutes
        )
        self.registry = ToolRegistry(correlator=self.correlator, metrics=self.metrics)
        self.llm = llm_backend or build_llm_backend(settings)
        self.cost_calc = CostCalculator(
            input_cost_per_1m=settings.llm_input_cost_per_1m_usd,
            output_cost_per_1m=settings.llm_output_cost_per_1m_usd,
        )

    def triage_event(self, event: LogEvent) -> PrioritizedAlert:
        """Correlate, investigate via tools, classify, and score a single LogEvent."""
        self.metrics.record_event_consumed(event.source_type)
        self.correlator.record(event)

        start = time.perf_counter()
        outcome = self.llm.triage(event, self.registry)
        elapsed_s = time.perf_counter() - start
        latency_ms = round(elapsed_s * 1000.0, 3)

        cost_usd = self.cost_calc.compute_usd(outcome.token_usage)
        cls = outcome.classification

        alert = PrioritizedAlert(
            event_id=event.event_id,
            event_timestamp=event.timestamp,
            source_type=event.source_type,
            host=event.host,
            src_ip=event.src_ip,
            user=event.user,
            is_suspicious=cls.is_suspicious,
            priority_score=cls.priority_score,
            severity=cls.severity,
            category=cls.category,
            confidence=cls.confidence,
            mitre_tactics=cls.mitre_tactics,
            mitre_techniques=cls.mitre_techniques,
            explanation=cls.explanation,
            evidence=cls.evidence,
            recommended_actions=cls.recommended_actions,
            tool_calls=outcome.tool_calls,
            provider=outcome.provider,
            model=outcome.model,
            token_usage=outcome.token_usage,
            estimated_cost_usd=cost_usd,
            triage_latency_ms=latency_ms,
        )

        self.metrics.record_triage_result(
            provider=outcome.provider,
            severity=alert.severity.value,
            category=alert.category.value,
            is_suspicious=alert.is_suspicious,
            priority_score=alert.priority_score,
            latency_seconds=elapsed_s,
            input_tokens=outcome.token_usage.input_tokens,
            output_tokens=outcome.token_usage.output_tokens,
            cost_usd=cost_usd,
        )
        return alert

    def process_raw_message(
        self,
        raw_payload: bytes | str,
        producer: AlertProducer,
    ) -> PrioritizedAlert | None:
        """Parse a Kafka message, triage it, and publish to output or DLQ topic."""
        raw_str = (
            raw_payload.decode("utf-8", errors="replace")
            if isinstance(raw_payload, (bytes, bytearray))
            else raw_payload
        )

        try:
            event = LogEvent.model_validate_json(raw_str)
        except (ValidationError, ValueError) as exc:
            self.metrics.record_error("deserialization")
            logger.warning("Invalid log payload routed to DLQ: %s", exc)
            dlq_body = json.dumps({"error": str(exc), "raw_payload": raw_str}).encode("utf-8")
            producer.send(self.settings.kafka_dlq_topic, key=None, value=dlq_body)
            return None

        try:
            alert = self.triage_event(event)
        except Exception as exc:  # noqa: BLE001
            self.metrics.record_error("llm_triage")
            logger.exception("Triage failed for event %s", event.event_id)
            dlq_body = json.dumps(
                {"error": str(exc), "event_id": event.event_id, "raw_payload": raw_str}
            ).encode("utf-8")
            producer.send(self.settings.kafka_dlq_topic, key=event.event_id, value=dlq_body)
            return None

        if alert.is_suspicious or self.settings.emit_benign_alerts:
            producer.send(
                self.settings.kafka_output_topic,
                key=alert.severity.value,
                value=alert.model_dump_json().encode("utf-8"),
            )
        return alert

    def run_until_empty(
        self,
        consumer: EventConsumer,
        producer: AlertProducer,
        max_messages: int | None = None,
        on_alert: Callable[[PrioritizedAlert], None] | None = None,
    ) -> list[PrioritizedAlert]:
        """Drain currently available messages (used for finite batch runs and tests)."""
        alerts: list[PrioritizedAlert] = []
        while max_messages is None or len(alerts) < max_messages:
            payload = consumer.poll_message(timeout_s=0.1)
            if payload is None:
                break
            alert = self.process_raw_message(payload, producer)
            consumer.commit()
            if alert is not None:
                alerts.append(alert)
                if on_alert:
                    on_alert(alert)
        producer.flush()
        return alerts

    def run_forever(
        self,
        consumer: EventConsumer,
        producer: AlertProducer,
        on_alert: Callable[[PrioritizedAlert], None] | None = None,
    ) -> None:
        """Continuously consume Kafka messages until SIGINT/SIGTERM."""
        running = True

        def _stop(_signum: int, _frame: object) -> None:
            nonlocal running
            running = False

        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGTERM, _stop)

        logger.info(
            "Starting triage loop: input=%s output=%s provider=%s model=%s",
            self.settings.kafka_input_topic,
            self.settings.kafka_output_topic,
            self.settings.llm_provider,
            self.settings.llm_model,
        )
        try:
            while running:
                payload = consumer.poll_message(timeout_s=1.0)
                if payload is None:
                    continue
                alert = self.process_raw_message(payload, producer)
                consumer.commit()
                if alert is not None and on_alert:
                    on_alert(alert)
        finally:
            producer.flush()
            consumer.close()
