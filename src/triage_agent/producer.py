"""Kafka producer utility for streaming synthetic security log events."""

from __future__ import annotations

import logging
import time

from triage_agent.eval.dataset import generate_benchmark_dataset
from triage_agent.kafka_io import AlertProducer

logger = logging.getLogger(__name__)


def stream_events(
    producer: AlertProducer,
    topic: str,
    count: int = 100,
    rate_per_sec: float = 10.0,
    seed: int = 42,
) -> int:
    """Publish realistic security log events to a Kafka topic at a controlled rate."""
    dataset = generate_benchmark_dataset(size=count, seed=seed)
    delay = 1.0 / rate_per_sec if rate_per_sec > 0 else 0.0

    sent = 0
    for item in dataset:
        evt = item.event
        producer.send(
            topic=topic,
            key=evt.host,
            value=evt.model_dump_json().encode("utf-8"),
        )
        sent += 1
        if delay > 0 and sent < len(dataset):
            time.sleep(delay)

    producer.flush()
    logger.info("Published %d log events to topic %s", sent, topic)
    return sent
