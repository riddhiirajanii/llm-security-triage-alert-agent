"""Security enrichment tools exposed to the triage LLM."""

from triage_agent.tools.asset_inventory import get_host_context, get_user_context
from triage_agent.tools.history_correlator import HistoryCorrelator
from triage_agent.tools.mitre_mapper import lookup_mitre_technique
from triage_agent.tools.registry import ToolRegistry, ToolSpec
from triage_agent.tools.threat_intel import check_domain_ioc, lookup_ip_reputation

__all__ = [
    "HistoryCorrelator",
    "ToolRegistry",
    "ToolSpec",
    "check_domain_ioc",
    "get_host_context",
    "get_user_context",
    "lookup_ip_reputation",
    "lookup_mitre_technique",
]
