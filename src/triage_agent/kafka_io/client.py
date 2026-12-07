"""Kafka consumer/producer abstractions and in-memory test bus."""

from __future__ import annotations

import json
import queue
from abc import ABC, abstractmethod
from collections import defaultdict
from typing import Any


class EventConsumer(ABC):
    """Abstract consumer interface for reading raw log payloads."""

    @abstractmethod
    def poll_message(self, timeout_s: float = 1.0) -> bytes | None:
        """Poll a single raw message payload, or return None on timeout."""

    @abstractmethod
    def commit(self) -> None:
        """Commit consumed offsets."""

    @abstractmethod
    def close(self) -> None:
        """Close underlying consumer resources."""


class AlertProducer(ABC):
    """Abstract producer interface for emitting triaged alerts or DLQ records."""

    @abstractmethod
    def send(self, topic: str, key: str | None, value: bytes) -> None:
        """Publish a message to the target topic."""

    @abstractmethod
    def flush(self, timeout_s: float = 5.0) -> None:
        """Flush buffered messages."""


class InMemoryKafkaBus:
    """Thread-safe in-memory Kafka topic simulator for local demos and unit tests."""

    def __init__(self) -> None:
        self._topics: dict[str, queue.Queue[tuple[str | None, bytes]]] = defaultdict(queue.Queue)

    def publish(self, topic: str, key: str | None, value: bytes) -> None:
        self._topics[topic].put((key, value))

    def poll(self, topic: str, timeout_s: float = 0.05) -> bytes | None:
        try:
            _, payload = self._topics[topic].get(timeout=timeout_s)
            return payload
        except queue.Empty:
            return None

    def drain(self, topic: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        q = self._topics[topic]
        while not q.empty():
            _, raw = q.get_nowait()
            items.append(json.loads(raw.decode("utf-8")))
        return items

    def size(self, topic: str) -> int:
        return self._topics[topic].qsize()


class InMemoryConsumer(EventConsumer):
    """Consumer backed by InMemoryKafkaBus."""

    def __init__(self, bus: InMemoryKafkaBus, topic: str) -> None:
        self._bus = bus
        self._topic = topic

    def poll_message(self, timeout_s: float = 0.05) -> bytes | None:
        return self._bus.poll(self._topic, timeout_s=timeout_s)

    def commit(self) -> None:
        return None

    def close(self) -> None:
        return None


class InMemoryProducer(AlertProducer):
    """Producer backed by InMemoryKafkaBus."""

    def __init__(self, bus: InMemoryKafkaBus) -> None:
        self._bus = bus

    def send(self, topic: str, key: str | None, value: bytes) -> None:
        self._bus.publish(topic, key, value)

    def flush(self, timeout_s: float = 5.0) -> None:
        return None


class ConfluentKafkaConsumer(EventConsumer):
    """Production Kafka consumer using confluent-kafka."""

    def __init__(
        self,
        bootstrap_servers: str,
        group_id: str,
        topic: str,
        auto_offset_reset: str = "earliest",
    ) -> None:
        try:
            from confluent_kafka import Consumer
        except ImportError as exc:
            raise RuntimeError(
                "confluent-kafka is required to connect to a live Kafka cluster."
            ) from exc

        self._consumer = Consumer(
            {
                "bootstrap.servers": bootstrap_servers,
                "group.id": group_id,
                "auto.offset.reset": auto_offset_reset,
                "enable.auto.commit": False,
            }
        )
        self._consumer.subscribe([topic])

    def poll_message(self, timeout_s: float = 1.0) -> bytes | None:
        msg = self._consumer.poll(timeout=timeout_s)
        if msg is None:
            return None
        if msg.error():
            raise RuntimeError(f"Kafka consumer error: {msg.error()}")
        return msg.value()

    def commit(self) -> None:
        self._consumer.commit(asynchronous=False)

    def close(self) -> None:
        self._consumer.close()


class ConfluentKafkaProducer(AlertProducer):
    """Production Kafka producer using confluent-kafka."""

    def __init__(self, bootstrap_servers: str) -> None:
        try:
            from confluent_kafka import Producer
        except ImportError as exc:
            raise RuntimeError(
                "confluent-kafka is required to connect to a live Kafka cluster."
            ) from exc

        self._producer = Producer(
            {
                "bootstrap.servers": bootstrap_servers,
                "acks": "all",
                "linger.ms": 10,
            }
        )

    def send(self, topic: str, key: str | None, value: bytes) -> None:
        self._producer.produce(
            topic=topic,
            key=key.encode("utf-8") if key else None,
            value=value,
        )
        self._producer.poll(0)

    def flush(self, timeout_s: float = 5.0) -> None:
        self._producer.flush(timeout=timeout_s)
