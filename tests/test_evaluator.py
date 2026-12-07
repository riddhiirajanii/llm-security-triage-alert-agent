"""Tests for the evaluation dataset, precision/recall/latency/cost harness, and reports."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from prometheus_client import CollectorRegistry, generate_latest

from triage_agent.agent import SecurityTriageAgent
from triage_agent.config import Settings
from triage_agent.eval import (
    evaluate_agent,
    generate_benchmark_dataset,
    load_labeled_jsonl,
    save_labeled_jsonl,
    write_evaluation_artifacts,
)
from triage_agent.metrics import TriageMetrics


class TestEvaluator(unittest.TestCase):
    def test_benchmark_evaluation_metrics_and_reports(self) -> None:
        dataset = generate_benchmark_dataset(size=90, seed=7)
        self.assertEqual(len(dataset), 90)

        with tempfile.TemporaryDirectory() as tmpdir:
            jsonl_path = Path(tmpdir) / "bench.jsonl"
            save_labeled_jsonl(dataset, jsonl_path)
            reloaded = load_labeled_jsonl(jsonl_path)
            self.assertEqual(len(reloaded), 90)

            settings = Settings(llm_provider="mock", llm_model="mock-tool-agent-v1")
            metrics = TriageMetrics(registry=CollectorRegistry())
            agent = SecurityTriageAgent(settings=settings, metrics=metrics)

            report, alerts = evaluate_agent(agent, reloaded, dataset_name="Test-Bench-90")
            self.assertEqual(len(alerts), 90)
            self.assertGreaterEqual(report.precision, 0.90)
            self.assertGreaterEqual(report.recall, 0.90)
            self.assertGreater(report.cost_per_1k_events_usd, 0.0)
            self.assertGreaterEqual(report.p95_latency_ms, report.p50_latency_ms)
            self.assertGreater(report.mean_priority_suspicious, report.mean_priority_benign)

            json_out, md_out = write_evaluation_artifacts(report, output_dir=tmpdir)
            self.assertTrue(json_out.exists())
            self.assertTrue(md_out.exists())

            prom_text = generate_latest(metrics.registry).decode("utf-8")
            self.assertIn("triage_eval_precision", prom_text)
            self.assertIn("triage_eval_recall", prom_text)


if __name__ == "__main__":
    unittest.main()
