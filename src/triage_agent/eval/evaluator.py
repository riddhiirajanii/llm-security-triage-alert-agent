"""Evaluation harness measuring precision/recall, latency percentiles, and cost per 1k events."""

from __future__ import annotations

import json
import math
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from triage_agent.agent import SecurityTriageAgent
from triage_agent.models import LabeledLogEvent, PrioritizedAlert, ThreatCategory


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return sorted_vals[lo]
    frac = rank - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def _safe_div(num: float, den: float) -> float:
    return num / den if den > 0 else 0.0


@dataclass
class EvaluationReport:
    """Comprehensive benchmark evaluation summary."""

    dataset_name: str
    total_events: int
    provider: str
    model: str
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    accuracy: float
    false_positive_rate: float
    category_accuracy: float
    per_category_metrics: dict[str, dict[str, float | int]]
    mean_latency_ms: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    total_input_tokens: int
    total_output_tokens: int
    avg_tokens_per_event: float
    total_cost_usd: float
    cost_per_1k_events_usd: float
    avg_tool_calls_per_event: float
    tool_call_counts: dict[str, int]
    mean_priority_suspicious: float
    mean_priority_benign: float
    top_quartile_precision: float
    misclassified_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataset_name": self.dataset_name,
            "total_events": self.total_events,
            "provider": self.provider,
            "model": self.model,
            "confusion_matrix": {"tp": self.tp, "fp": self.fp, "tn": self.tn, "fn": self.fn},
            "binary_metrics": {
                "precision": round(self.precision, 4),
                "recall": round(self.recall, 4),
                "f1": round(self.f1, 4),
                "accuracy": round(self.accuracy, 4),
                "false_positive_rate": round(self.false_positive_rate, 4),
            },
            "category_accuracy": round(self.category_accuracy, 4),
            "per_category_metrics": self.per_category_metrics,
            "latency_ms": {
                "mean": round(self.mean_latency_ms, 3),
                "p50": round(self.p50_latency_ms, 3),
                "p95": round(self.p95_latency_ms, 3),
                "p99": round(self.p99_latency_ms, 3),
            },
            "cost_and_tokens": {
                "total_input_tokens": self.total_input_tokens,
                "total_output_tokens": self.total_output_tokens,
                "avg_tokens_per_event": round(self.avg_tokens_per_event, 2),
                "total_cost_usd": round(self.total_cost_usd, 6),
                "cost_per_1k_events_usd": round(self.cost_per_1k_events_usd, 4),
            },
            "tool_usage": {
                "avg_tool_calls_per_event": round(self.avg_tool_calls_per_event, 2),
                "tool_call_counts": self.tool_call_counts,
            },
            "ranking_quality": {
                "mean_priority_suspicious": round(self.mean_priority_suspicious, 2),
                "mean_priority_benign": round(self.mean_priority_benign, 2),
                "top_quartile_precision": round(self.top_quartile_precision, 4),
            },
            "misclassified_ids": self.misclassified_ids,
        }

    def to_markdown(self) -> str:
        lines = [
            f"# Evaluation Report — {self.dataset_name}",
            "",
            f"- **Provider / Model**: `{self.provider}` / `{self.model}`",
            f"- **Total Events Evaluated**: `{self.total_events}`",
            "",
            "## Binary Suspicion Classification",
            "",
            "| Metric | Value |",
            "|---|---|",
            f"| Precision | `{self.precision:.4f}` |",
            f"| Recall | `{self.recall:.4f}` |",
            f"| F1 Score | `{self.f1:.4f}` |",
            f"| Accuracy | `{self.accuracy:.4f}` |",
            f"| False Positive Rate | `{self.false_positive_rate:.4f}` |",
            f"| Confusion Matrix (TP / FP / TN / FN) | `{self.tp} / {self.fp} / {self.tn} / {self.fn}` |",
            f"| Category Exact-Match Accuracy | `{self.category_accuracy:.4f}` |",
            "",
            "## Latency & Cost Efficiency",
            "",
            "| Metric | Value |",
            "|---|---|",
            f"| Mean Latency | `{self.mean_latency_ms:.3f} ms` |",
            f"| P50 Latency | `{self.p50_latency_ms:.3f} ms` |",
            f"| P95 Latency | `{self.p95_latency_ms:.3f} ms` |",
            f"| P99 Latency | `{self.p99_latency_ms:.3f} ms` |",
            f"| Avg Tokens / Event | `{self.avg_tokens_per_event:.1f}` |",
            f"| Cost per 1,000 Events | `\\${self.cost_per_1k_events_usd:.4f}` |",
            f"| Avg Tool Calls / Event | `{self.avg_tool_calls_per_event:.2f}` |",
            "",
            "## Per-Category Breakdown",
            "",
            "| Category | Support | Precision | Recall | F1 |",
            "|---|---:|---:|---:|---:|",
        ]
        for cat, stats in sorted(self.per_category_metrics.items()):
            lines.append(
                f"| `{cat}` | {stats['support']} | {stats['precision']:.4f} | "
                f"{stats['recall']:.4f} | {stats['f1']:.4f} |"
            )
        return "\n".join(lines) + "\n"


def evaluate_agent(
    agent: SecurityTriageAgent,
    dataset: list[LabeledLogEvent],
    dataset_name: str = "SOC-LogBench-v1",
) -> tuple[EvaluationReport, list[PrioritizedAlert]]:
    """Run the triage agent over a labeled dataset and compute evaluation metrics."""
    if not dataset:
        raise ValueError("Evaluation dataset cannot be empty.")

    alerts: list[PrioritizedAlert] = []
    latencies: list[float] = []
    tool_counter: Counter[str] = Counter()
    misclassified: list[str] = []

    tp = fp = tn = fn = 0
    cat_exact = 0
    total_in_tokens = 0
    total_out_tokens = 0
    total_cost = 0.0
    suspicious_scores: list[int] = []
    benign_scores: list[int] = []

    per_cat_tp: Counter[str] = Counter()
    per_cat_fp: Counter[str] = Counter()
    per_cat_fn: Counter[str] = Counter()
    per_cat_support: Counter[str] = Counter()

    scored_pairs: list[tuple[int, bool]] = []

    for sample in dataset:
        alert = agent.triage_event(sample.event)
        alerts.append(alert)

        latencies.append(alert.triage_latency_ms)
        total_in_tokens += alert.token_usage.input_tokens
        total_out_tokens += alert.token_usage.output_tokens
        total_cost += alert.estimated_cost_usd
        for tc in alert.tool_calls:
            tool_counter[tc.tool_name] += 1

        exp_susp = sample.expected_suspicious
        pred_susp = alert.is_suspicious
        scored_pairs.append((alert.priority_score, exp_susp))

        if exp_susp:
            suspicious_scores.append(alert.priority_score)
        else:
            benign_scores.append(alert.priority_score)

        if exp_susp and pred_susp:
            tp += 1
        elif not exp_susp and pred_susp:
            fp += 1
            misclassified.append(sample.event.event_id)
        elif not exp_susp and not pred_susp:
            tn += 1
        else:
            fn += 1
            misclassified.append(sample.event.event_id)

        exp_cat = sample.expected_category.value
        pred_cat = alert.category.value
        per_cat_support[exp_cat] += 1
        if exp_cat == pred_cat:
            cat_exact += 1
            per_cat_tp[exp_cat] += 1
        else:
            per_cat_fn[exp_cat] += 1
            per_cat_fp[pred_cat] += 1

    n = len(dataset)
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2.0 * precision * recall, precision + recall)
    accuracy = _safe_div(tp + tn, n)
    fpr = _safe_div(fp, fp + tn)
    cat_accuracy = _safe_div(cat_exact, n)

    sorted_lat = sorted(latencies)
    mean_lat = sum(sorted_lat) / n
    p50 = _percentile(sorted_lat, 50.0)
    p95 = _percentile(sorted_lat, 95.0)
    p99 = _percentile(sorted_lat, 99.0)

    # Top-25% priority ranking precision
    scored_pairs.sort(key=lambda pair: pair[0], reverse=True)
    top_k = max(1, n // 4)
    top_quartile_precision = sum(1 for _, is_pos in scored_pairs[:top_k] if is_pos) / top_k

    per_category_metrics: dict[str, dict[str, float | int]] = {}
    for cat in [c.value for c in ThreatCategory]:
        support = per_cat_support[cat]
        if support == 0 and per_cat_fp[cat] == 0:
            continue
        c_tp = per_cat_tp[cat]
        c_fp = per_cat_fp[cat]
        c_fn = per_cat_fn[cat]
        c_prec = _safe_div(c_tp, c_tp + c_fp)
        c_rec = _safe_div(c_tp, c_tp + c_fn)
        c_f1 = _safe_div(2.0 * c_prec * c_rec, c_prec + c_rec)
        per_category_metrics[cat] = {
            "support": support,
            "precision": round(c_prec, 4),
            "recall": round(c_rec, 4),
            "f1": round(c_f1, 4),
        }

    cost_per_1k = (total_cost / n) * 1000.0
    total_tools = sum(tool_counter.values())

    agent.metrics.record_evaluation_summary(
        precision=precision,
        recall=recall,
        f1=f1,
        p95_latency_ms=p95,
    )

    report = EvaluationReport(
        dataset_name=dataset_name,
        total_events=n,
        provider=alerts[0].provider,
        model=alerts[0].model,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        accuracy=accuracy,
        false_positive_rate=fpr,
        category_accuracy=cat_accuracy,
        per_category_metrics=per_category_metrics,
        mean_latency_ms=mean_lat,
        p50_latency_ms=p50,
        p95_latency_ms=p95,
        p99_latency_ms=p99,
        total_input_tokens=total_in_tokens,
        total_output_tokens=total_out_tokens,
        avg_tokens_per_event=(total_in_tokens + total_out_tokens) / n,
        total_cost_usd=total_cost,
        cost_per_1k_events_usd=cost_per_1k,
        avg_tool_calls_per_event=total_tools / n,
        tool_call_counts=dict(tool_counter),
        mean_priority_suspicious=_safe_div(sum(suspicious_scores), len(suspicious_scores)),
        mean_priority_benign=_safe_div(sum(benign_scores), len(benign_scores)),
        top_quartile_precision=top_quartile_precision,
        misclassified_ids=misclassified,
    )
    return report, alerts


def write_evaluation_artifacts(
    report: EvaluationReport,
    output_dir: str | Path = "reports",
) -> tuple[Path, Path]:
    """Save JSON and Markdown evaluation reports to disk."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "eval_results.json"
    md_path = out / "eval_report.md"
    json_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    md_path.write_text(report.to_markdown(), encoding="utf-8")
    return json_path, md_path
