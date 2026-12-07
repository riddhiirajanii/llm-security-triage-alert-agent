"""Unit tests for security enrichment tools and ToolRegistry."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from prometheus_client import CollectorRegistry

from triage_agent.metrics import TriageMetrics
from triage_agent.models import LogEvent
from triage_agent.tools import (
    HistoryCorrelator,
    ToolRegistry,
    check_domain_ioc,
    get_host_context,
    get_user_context,
    lookup_ip_reputation,
    lookup_mitre_technique,
)


class TestSecurityTools(unittest.TestCase):
    def test_ip_reputation_malicious_allowlist_and_private(self) -> None:
        mal = lookup_ip_reputation("185.220.101.42")
        self.assertEqual(mal["reputation"], "malicious")
        self.assertIn("tor_exit_node", mal["threat_types"])

        allow = lookup_ip_reputation("10.10.5.20")
        self.assertEqual(allow["reputation"], "benign_internal")
        self.assertEqual(allow["role"], "authorized_nessus_scanner")

        priv = lookup_ip_reputation("192.168.10.5")
        self.assertEqual(priv["reputation"], "internal_private")
        self.assertTrue(priv["is_private"])

    def test_domain_ioc_known_dga_and_trusted(self) -> None:
        bad = check_domain_ioc("https://exfil-drop.top/payload.bin")
        self.assertEqual(bad["reputation"], "malicious")

        trusted = check_domain_ioc("https://pypi.org/simple/pydantic/")
        self.assertEqual(trusted["reputation"], "benign_trusted")

        dga = check_domain_ioc("https://q9w8e7r6t5y4u3i2.top/checkin")
        self.assertEqual(dga["reputation"], "suspicious")

    def test_asset_and_user_context(self) -> None:
        host = get_host_context("prod-db-01")
        self.assertEqual(host["criticality"], "critical")
        self.assertIn("PCI-DSS", host["compliance_scope"])

        usr = get_user_context("root")
        self.assertFalse(usr["interactive_login_allowed"])

    def test_history_correlator_burst_and_metrics_registry(self) -> None:
        correlator = HistoryCorrelator(window_minutes=15)
        now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        for idx in range(5):
            correlator.record(
                LogEvent(
                    event_id=f"e-{idx}",
                    timestamp=now + timedelta(seconds=idx * 3),
                    source_type="auth",
                    src_ip="185.220.101.42",
                    dst_port=22 + idx,
                    user="admin",
                    host=f"prod-host-{idx % 2}",
                    action="ssh_login",
                    status="failed",
                )
            )
        summary = correlator.query_recent_events(src_ip="185.220.101.42", user="admin")
        self.assertEqual(summary["matching_events"], 5)
        self.assertEqual(summary["failed_auth_count"], 5)
        self.assertEqual(summary["distinct_dst_ports"], 5)

        metrics = TriageMetrics(registry=CollectorRegistry())
        registry = ToolRegistry(correlator=correlator, metrics=metrics)
        trace = registry.execute("lookup_mitre_technique", {"query_or_id": "T1110"})
        self.assertTrue(trace.success)
        self.assertEqual(trace.result["technique_id"], "T1110")

        unknown = registry.execute("nonexistent_tool", {})
        self.assertFalse(unknown.success)


if __name__ == "__main__":
    unittest.main()
