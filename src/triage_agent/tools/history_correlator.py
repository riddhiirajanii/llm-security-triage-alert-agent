"""Stateful sliding-window event correlator for burst, scan, and exfiltration detection."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Any

from triage_agent.models import LogEvent


class HistoryCorrelator:
    """Tracks recent log events in memory to surface behavioral velocity and fanout."""

    def __init__(self, window_minutes: int = 15, max_events: int = 10_000) -> None:
        self._window = timedelta(minutes=window_minutes)
        self._events: deque[LogEvent] = deque(maxlen=max_events)
        self._lock = Lock()

    def record(self, event: LogEvent) -> None:
        """Append a newly observed event and prune expired entries."""
        with self._lock:
            self._events.append(event)
            self._prune_locked(event.timestamp)

    def _prune_locked(self, reference_ts: datetime) -> None:
        cutoff = reference_ts - self._window
        while self._events:
            head_ts = self._events[0].timestamp
            if head_ts.tzinfo is None:
                head_ts = head_ts.replace(tzinfo=timezone.utc)
            ref = reference_ts if reference_ts.tzinfo else reference_ts.replace(tzinfo=timezone.utc)
            if head_ts < (ref - self._window):
                self._events.popleft()
            else:
                break

    def query_recent_events(
        self,
        src_ip: str | None = None,
        user: str | None = None,
        window_minutes: int = 15,
    ) -> dict[str, Any]:
        """Summarize recent failed logins, port fanout, lateral host hops, and bytes_out."""
        with self._lock:
            if not self._events:
                return {
                    "src_ip": src_ip,
                    "user": user,
                    "window_minutes": window_minutes,
                    "matching_events": 0,
                    "failed_auth_count": 0,
                    "distinct_dst_ports": 0,
                    "distinct_hosts": 0,
                    "total_bytes_out": 0,
                }

            latest_ts = self._events[-1].timestamp
            if latest_ts.tzinfo is None:
                latest_ts = latest_ts.replace(tzinfo=timezone.utc)
            cutoff = latest_ts - timedelta(minutes=window_minutes)

            failed_auth = 0
            dst_ports: set[int] = set()
            hosts: set[str] = set()
            total_bytes_out = 0
            recent_actions: list[str] = []
            matches = 0

            for evt in self._events:
                ts = evt.timestamp if evt.timestamp.tzinfo else evt.timestamp.replace(tzinfo=timezone.utc)
                if ts < cutoff:
                    continue
                ip_match = bool(src_ip and evt.src_ip == src_ip)
                user_match = bool(user and evt.user == user)
                if not (ip_match or user_match):
                    continue
                matches += 1
                if evt.action in {"ssh_login", "auth_login", "iam_login", "kerberos_auth"} and evt.status in {
                    "failed",
                    "denied",
                    "failure",
                }:
                    failed_auth += 1
                if evt.dst_port is not None:
                    dst_ports.add(evt.dst_port)
                if evt.host:
                    hosts.add(evt.host)
                total_bytes_out += evt.bytes_out
                if len(recent_actions) < 8:
                    recent_actions.append(f"{evt.action}:{evt.status}@{evt.host}")

            return {
                "src_ip": src_ip,
                "user": user,
                "window_minutes": window_minutes,
                "matching_events": matches,
                "failed_auth_count": failed_auth,
                "distinct_dst_ports": len(dst_ports),
                "distinct_hosts": len(hosts),
                "total_bytes_out": total_bytes_out,
                "recent_actions_sample": recent_actions,
            }

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
