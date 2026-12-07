"""Tool registry providing schemas for LLM function calling and instrumented execution."""

from __future__ import annotations

import json
import time
from typing import Any, Callable

from triage_agent.metrics import TriageMetrics
from triage_agent.models import ToolCallTrace
from triage_agent.tools.asset_inventory import get_host_context, get_user_context
from triage_agent.tools.history_correlator import HistoryCorrelator
from triage_agent.tools.mitre_mapper import lookup_mitre_technique
from triage_agent.tools.threat_intel import check_domain_ioc, lookup_ip_reputation


class ToolSpec:
    """Definition of an agent-callable security enrichment tool."""

    def __init__(
        self,
        name: str,
        description: str,
        parameters: dict[str, Any],
        handler: Callable[..., dict[str, Any]],
    ) -> None:
        self.name = name
        self.description = description
        self.parameters = parameters
        self.handler = handler

    def to_gemini_tool(self) -> dict[str, Any]:
        """Return function declaration dictionary compatible with Gemini Interactions API."""
        return {
            "type": "function",
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
        }

    def to_openai_tool(self) -> dict[str, Any]:
        """Return function declaration dictionary compatible with OpenAI Chat Completions API."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


class ToolRegistry:
    """Central dispatcher and schema provider for security investigation tools."""

    def __init__(
        self,
        correlator: HistoryCorrelator,
        metrics: TriageMetrics | None = None,
    ) -> None:
        self.correlator = correlator
        self.metrics = metrics
        self._specs: dict[str, ToolSpec] = {}
        self._register_defaults()

    def _register_defaults(self) -> None:
        specs = [
            ToolSpec(
                name="lookup_ip_reputation",
                description="Check an IP address against threat intelligence feeds, Tor exit lists, and internal allowlists.",
                parameters={
                    "type": "object",
                    "properties": {
                        "ip": {"type": "string", "description": "IPv4 or IPv6 address to evaluate."}
                    },
                    "required": ["ip"],
                },
                handler=lambda ip: lookup_ip_reputation(ip),
            ),
            ToolSpec(
                name="check_domain_ioc",
                description="Check a domain or URL against known C2/exfiltration IOCs, DGA entropy, and high-risk TLDs.",
                parameters={
                    "type": "object",
                    "properties": {
                        "domain_or_uri": {
                            "type": "string",
                            "description": "Domain name or full HTTP/HTTPS URI to inspect.",
                        }
                    },
                    "required": ["domain_or_uri"],
                },
                handler=lambda domain_or_uri: check_domain_ioc(domain_or_uri),
            ),
            ToolSpec(
                name="get_host_context",
                description="Retrieve asset criticality, environment (prod/dev), role, and compliance scope for a host.",
                parameters={
                    "type": "object",
                    "properties": {
                        "host": {"type": "string", "description": "Hostname from the log event."}
                    },
                    "required": ["host"],
                },
                handler=lambda host: get_host_context(host),
            ),
            ToolSpec(
                name="get_user_context",
                description="Retrieve identity privilege level, service account status, and allowed hosts/actions for a user.",
                parameters={
                    "type": "object",
                    "properties": {
                        "user": {"type": "string", "description": "Username or service principal."}
                    },
                    "required": ["user"],
                },
                handler=lambda user: get_user_context(user),
            ),
            ToolSpec(
                name="query_recent_events",
                description="Query sliding-window correlation metrics (failed auth bursts, port fanout, host hops, bytes_out).",
                parameters={
                    "type": "object",
                    "properties": {
                        "src_ip": {"type": "string", "description": "Optional source IP to correlate."},
                        "user": {"type": "string", "description": "Optional username to correlate."},
                        "window_minutes": {
                            "type": "integer",
                            "description": "Lookback window in minutes (default 15).",
                        },
                    },
                },
                handler=lambda src_ip=None, user=None, window_minutes=15: (
                    self.correlator.query_recent_events(
                        src_ip=src_ip, user=user, window_minutes=int(window_minutes or 15)
                    )
                ),
            ),
            ToolSpec(
                name="lookup_mitre_technique",
                description="Look up MITRE ATT&CK technique IDs and tactics by ID (e.g. T1110) or keyword.",
                parameters={
                    "type": "object",
                    "properties": {
                        "query_or_id": {
                            "type": "string",
                            "description": "MITRE technique ID or descriptive behavior keywords.",
                        }
                    },
                    "required": ["query_or_id"],
                },
                handler=lambda query_or_id: lookup_mitre_technique(query_or_id),
            ),
        ]
        for spec in specs:
            self._specs[spec.name] = spec

    def gemini_tools(self) -> list[dict[str, Any]]:
        return [spec.to_gemini_tool() for spec in self._specs.values()]

    def openai_tools(self) -> list[dict[str, Any]]:
        return [spec.to_openai_tool() for spec in self._specs.values()]

    def execute(self, name: str, arguments: dict[str, Any] | str) -> ToolCallTrace:
        """Execute a registered tool by name and record latency & Prometheus metrics."""
        parsed_args: dict[str, Any]
        if isinstance(arguments, str):
            try:
                parsed_args = json.loads(arguments) if arguments.strip() else {}
            except json.JSONDecodeError:
                parsed_args = {}
        else:
            parsed_args = dict(arguments or {})

        start = time.perf_counter()
        spec = self._specs.get(name)
        if spec is None:
            elapsed = time.perf_counter() - start
            if self.metrics:
                self.metrics.record_tool_call(name, elapsed, success=False)
            return ToolCallTrace(
                tool_name=name,
                arguments=parsed_args,
                result={"error": f"Unknown tool: {name}"},
                duration_ms=round(elapsed * 1000.0, 3),
                success=False,
            )

        try:
            result = spec.handler(**parsed_args)
            elapsed = time.perf_counter() - start
            if self.metrics:
                self.metrics.record_tool_call(name, elapsed, success=True)
            return ToolCallTrace(
                tool_name=name,
                arguments=parsed_args,
                result=result,
                duration_ms=round(elapsed * 1000.0, 3),
                success=True,
            )
        except Exception as exc:  # noqa: BLE001
            elapsed = time.perf_counter() - start
            if self.metrics:
                self.metrics.record_tool_call(name, elapsed, success=False)
            return ToolCallTrace(
                tool_name=name,
                arguments=parsed_args,
                result={"error": str(exc)},
                duration_ms=round(elapsed * 1000.0, 3),
                success=False,
            )
