"""Command-line interface for running the Kafka triage agent, producer, and evaluator."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from triage_agent.agent import SecurityTriageAgent
from triage_agent.config import Settings
from triage_agent.eval import (
    evaluate_agent,
    generate_benchmark_dataset,
    load_labeled_jsonl,
    write_evaluation_artifacts,
)
from triage_agent.kafka_io import (
    ConfluentKafkaConsumer,
    ConfluentKafkaProducer,
    InMemoryConsumer,
    InMemoryKafkaBus,
    InMemoryProducer,
)
from triage_agent.metrics import TriageMetrics, start_metrics_server
from triage_agent.models import PrioritizedAlert
from triage_agent.producer import stream_events

app = typer.Typer(help="LLM Security Alert Triage Agent CLI")
console = Console()


def _configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )


def _print_alert(alert: PrioritizedAlert) -> None:
    if alert.is_suspicious:
        console.print(
            f"[bold red][{alert.severity.value} P{alert.priority_score}][/bold red] "
            f"{alert.category.value} | host={alert.host} src={alert.src_ip} | "
            f"tools={len(alert.tool_calls)} | {alert.explanation}"
        )


@app.command()
def run(
    metrics_port: Optional[int] = typer.Option(None, help="Override Prometheus /metrics port."),
) -> None:
    """Start the Kafka consumer triage loop and Prometheus metrics exporter."""
    settings = Settings()
    _configure_logging(settings.log_level)
    port = metrics_port or settings.prometheus_port

    metrics = TriageMetrics()
    start_metrics_server(port=port, registry=metrics.registry)
    console.print(f"[green]Prometheus metrics listening on :{port}/metrics[/green]")

    agent = SecurityTriageAgent(settings=settings, metrics=metrics)
    consumer = ConfluentKafkaConsumer(
        bootstrap_servers=settings.kafka_bootstrap_servers,
        group_id=settings.kafka_group_id,
        topic=settings.kafka_input_topic,
        auto_offset_reset=settings.kafka_auto_offset_reset,
    )
    producer = ConfluentKafkaProducer(bootstrap_servers=settings.kafka_bootstrap_servers)
    agent.run_forever(consumer=consumer, producer=producer, on_alert=_print_alert)


@app.command()
def produce(
    count: int = typer.Option(100, help="Number of security log events to stream."),
    rate: float = typer.Option(10.0, help="Events per second."),
    seed: int = typer.Option(42, help="Random seed for reproducible telemetry."),
) -> None:
    """Stream synthetic security log events into the configured Kafka input topic."""
    settings = Settings()
    _configure_logging(settings.log_level)
    producer = ConfluentKafkaProducer(bootstrap_servers=settings.kafka_bootstrap_servers)
    sent = stream_events(
        producer=producer,
        topic=settings.kafka_input_topic,
        count=count,
        rate_per_sec=rate,
        seed=seed,
    )
    console.print(f"[green]Streamed {sent} events to Kafka topic '{settings.kafka_input_topic}'.[/green]")


@app.command("eval")
def evaluate(
    size: int = typer.Option(210, help="Benchmark dataset size when generating synthetic data."),
    dataset_path: Optional[Path] = typer.Option(None, help="Optional path to custom labeled JSONL."),
    output_dir: Path = typer.Option(Path("reports"), help="Directory for JSON/Markdown reports."),
    serve_metrics: bool = typer.Option(False, help="Expose Prometheus /metrics briefly after eval."),
) -> None:
    """Evaluate precision/recall, latency, and cost per 1k events on the benchmark dataset."""
    settings = Settings()
    _configure_logging(settings.log_level)
    metrics = TriageMetrics()
    agent = SecurityTriageAgent(settings=settings, metrics=metrics)

    if dataset_path:
        dataset = load_labeled_jsonl(dataset_path)
        dataset_name = dataset_path.name
    else:
        dataset = generate_benchmark_dataset(size=size, seed=42)
        dataset_name = f"SOC-LogBench-v1 ({len(dataset)} events)"

    report, _ = evaluate_agent(agent=agent, dataset=dataset, dataset_name=dataset_name)
    json_path, md_path = write_evaluation_artifacts(report, output_dir=output_dir)

    table = Table(title=f"Evaluation Summary: {dataset_name}")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="bold white")
    table.add_row("Provider / Model", f"{report.provider} / {report.model}")
    table.add_row("Precision", f"{report.precision:.4f}")
    table.add_row("Recall", f"{report.recall:.4f}")
    table.add_row("F1 Score", f"{report.f1:.4f}")
    table.add_row("Category Accuracy", f"{report.category_accuracy:.4f}")
    table.add_row("Confusion (TP/FP/TN/FN)", f"{report.tp}/{report.fp}/{report.tn}/{report.fn}")
    table.add_row("Latency (mean / p95 / p99)", f"{report.mean_latency_ms:.2f} / {report.p95_latency_ms:.2f} / {report.p99_latency_ms:.2f} ms")
    table.add_row("Cost per 1k Events", f"${report.cost_per_1k_events_usd:.4f}")
    table.add_row("Avg Tool Calls / Event", f"{report.avg_tool_calls_per_event:.2f}")
    console.print(table)
    console.print(f"Saved reports: {json_path} and {md_path}")

    if serve_metrics:
        start_metrics_server(port=settings.prometheus_port, registry=metrics.registry)
        console.print(f"Serving metrics at http://localhost:{settings.prometheus_port}/metrics (Ctrl+C to exit)")
        import time

        while True:
            time.sleep(1)


@app.command()
def demo(
    count: int = typer.Option(30, help="Number of events to replay through in-memory Kafka bus."),
) -> None:
    """Run an end-to-end local demo using the in-memory Kafka bus (no Docker required)."""
    settings = Settings()
    _configure_logging(settings.log_level)

    bus = InMemoryKafkaBus()
    producer = InMemoryProducer(bus)
    consumer = InMemoryConsumer(bus, settings.kafka_input_topic)

    stream_events(
        producer=producer,
        topic=settings.kafka_input_topic,
        count=count,
        rate_per_sec=0.0,
    )

    metrics = TriageMetrics()
    agent = SecurityTriageAgent(settings=settings, metrics=metrics)
    alerts = agent.run_until_empty(consumer=consumer, producer=producer)

    suspicious = sorted(
        [a for a in alerts if a.is_suspicious],
        key=lambda a: a.priority_score,
        reverse=True,
    )
    console.print(
        f"[green]Processed {len(alerts)} events from '{settings.kafka_input_topic}' -> "
        f"flagged {len(suspicious)} suspicious alerts in '{settings.kafka_output_topic}'.[/green]"
    )
    for alert in suspicious[:8]:
        _print_alert(alert)


if __name__ == "__main__":
    app()
