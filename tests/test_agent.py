"""Integration tests for Kafka ingestion, tool-using triage, DLQ, and prioritization."""

from __future__ import annotations

import unittest

from prometheus_client import CollectorRegistry, generate_latest

from triage_agent.agent import SecurityTriageAgent
from triage_agent.config import Settings
from triage_agent.kafka_io import InMemoryConsumer, InMemoryKafkaBus, InMemoryProducer
from triage_agent.metrics import TriageMetrics
from triage_agent.models import LogEvent, Severity, ThreatCategory


class TestSecurityTriageAgent(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = Settings(llm_provider="mock", llm_model="mock-tool-agent-v1")
        self.metrics = TriageMetrics(registry=CollectorRegistry())
        self.agent = SecurityTriageAgent(settings=self.settings, metrics=self.metrics)

    def test_kafka_bus_triage_and_dlq(self) -> None:
        bus = InMemoryKafkaBus()
        producer = InMemoryProducer(bus)
        consumer = InMemoryConsumer(bus, self.settings.kafka_input_topic)

        # 1. Malicious encoded PowerShell on workstation
        attack_evt = LogEvent(
            event_id="evt-ps-1",
            source_type="edr",
            src_ip="10.30.4.19",
            user="bob.patel",
            host="dev-ws-19",
            action="process_create",
            status="allowed",
            process="powershell.exe",
            command_line="powershell.exe -EncodedCommand SQBFAFgA",
        )
        # 2. Authorized Nessus scanner (should not false-positive)
        nessus_evt = LogEvent(
            event_id="evt-nessus-1",
            source_type="firewall",
            src_ip="10.10.5.20",
            dst_ip="10.10.12.22",
            dst_port=443,
            host="prod-api-02",
            action="port_scan",
            status="allowed",
        )

        producer.send(
            self.settings.kafka_input_topic,
            key="dev-ws-19",
            value=attack_evt.model_dump_json().encode("utf-8"),
        )
        producer.send(
            self.settings.kafka_input_topic,
            key="prod-api-02",
            value=nessus_evt.model_dump_json().encode("utf-8"),
        )
        # 3. Malformed payload -> DLQ
        producer.send(self.settings.kafka_input_topic, key=None, value=b"{not-valid-json")

        alerts = self.agent.run_until_empty(consumer=consumer, producer=producer)
        self.assertEqual(len(alerts), 2)

        ps_alert, nessus_alert = alerts
        self.assertTrue(ps_alert.is_suspicious)
        self.assertEqual(ps_alert.category, ThreatCategory.COMMAND_EXECUTION)
        self.assertIn(ps_alert.severity, {Severity.HIGH, Severity.CRITICAL})
        self.assertGreaterEqual(len(ps_alert.tool_calls), 4)
        self.assertTrue(any("T1059" in t for t in ps_alert.mitre_techniques))

        self.assertFalse(nessus_alert.is_suspicious)
        self.assertEqual(nessus_alert.category, ThreatCategory.BENIGN)

        triaged_msgs = bus.drain(self.settings.kafka_output_topic)
        dlq_msgs = bus.drain(self.settings.kafka_dlq_topic)
        self.assertEqual(len(triaged_msgs), 2)
        self.assertEqual(len(dlq_msgs), 1)

        # Verify Prometheus exposition includes expected metric families
        prom_text = generate_latest(self.metrics.registry).decode("utf-8")
        self.assertIn("triage_events_consumed_total", prom_text)
        self.assertIn("triage_alerts_produced_total", prom_text)
        self.assertIn("triage_cost_per_1k_events_usd", prom_text)
        self.assertIn("triage_tool_calls_total", prom_text)


if __name__ == "__main__":
    unittest.main()
