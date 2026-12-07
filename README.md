# LLM Security Alert Triage Agent

An event-driven SOC alert triage agent built with **Python**, **Apache Kafka**, **LLM Tool Use** (Google Gemini Interactions API / OpenAI-compatible / offline deterministic tool-use simulator), **Prometheus**, and **Grafana**.

It consumes raw security log events from Kafka (`security.logs.raw`), investigates each event via multi-step enrichment tool calls, classifies suspicious activity with MITRE ATT&CK mapping, and produces prioritized, explained alerts (`security.alerts.triaged`) with dead-letter routing (`security.alerts.dlq`).

## Architecture

```mermaid
flowchart LR
    K1["Kafka Topic: security.logs.raw"] --> Agent["SecurityTriageAgent"]
    Agent --> Corr["HistoryCorrelator (15m Sliding Window)"]
    Agent --> LLM["Tool-Using LLM Backend (Gemini / OpenAI / Mock)"]
    LLM <--> Tools["ToolRegistry: TI IP/Domain, Asset/User Context, History, MITRE"]
    Agent --> K2["Kafka Topic: security.alerts.triaged"]
    Agent --> DLQ["Kafka Topic: security.alerts.dlq"]
    Agent --> Prom["Prometheus /metrics (:8000)"]
    Prom --> Graf["Grafana Dashboard (:3000)"]
```

## Security Enrichment Tools

During triage, the LLM invokes registered tools via function calling (`src/triage_agent/tools/`):
- `lookup_ip_reputation(ip)` — Checks Tor exit nodes, C2 feeds, internal allowlists (e.g., authorized vulnerability scanners, backup orchestrators), and RFC1918 classification.
- `check_domain_ioc(domain_or_uri)` — Detects known malicious domains, high-risk TLDs, trusted vendor domains, and Shannon-entropy DGA candidates.
- `get_host_context(host)` — Returns environment, asset criticality (`critical`/`high`/`medium`), role, and compliance scope (`PCI-DSS`, `SOC2`).
- `get_user_context(user)` — Returns privilege level, service account flag, allowed hosts, and login policies.
- `query_recent_events(src_ip, user, window_minutes)` — Queries the stateful sliding-window correlator for failed auth bursts, port fanout, host hops, and cumulative `bytes_out`.
- `lookup_mitre_technique(query_or_id)` — Maps observed behaviors to MITRE ATT&CK tactics and techniques (`T1110`, `T1021`, `T1048`, `T1548`, `T1059`, `T1071`, `T1046`, `T1078`).

## Quickstart (Local / No Docker Required)

```bash
cd llm-security-alert-triage-agent
pip install -e ".[dev]"
```

Run the unit & integration tests:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Run the in-memory Kafka pipeline demo:

```bash
PYTHONPATH=src python -m triage_agent.cli demo --count 30
```

Run the benchmark evaluation (precision/recall, latency, cost per 1k events):

```bash
PYTHONPATH=src python -m triage_agent.cli eval --size 210
```

## Full Stack with Kafka, Prometheus & Grafana (Docker Compose)

1. Copy `.env.example` to `.env` and set `LLM_PROVIDER` (`mock`, `gemini`, or `openai`) plus your API key if using a live LLM.
2. Start Kafka (KRaft mode), the triage agent, Prometheus, Grafana, and the synthetic log producer:

```bash
docker compose --profile demo up --build
```

- **Prometheus**: `http://localhost:9090` (scrapes `triage-agent:8000/metrics`)
- **Grafana**: `http://localhost:3000` (`admin` / `admin`, auto-provisioned **LLM Security Alert Triage Agent** dashboard)

## Benchmark Evaluation (`SOC-LogBench-v1`, 210 Events)

Measured with `python -m triage_agent.cli eval --size 210` using `mock` tool-use agent (`gemini-4-hydrogen` token pricing `$0.30/1M` input, `$1.20/1M` output):

| Metric | Value |
|---|---|
| Precision | `0.9333` |
| Recall | `1.0000` |
| F1 Score | `0.9655` |
| Category Exact-Match Accuracy | `0.9571` |
| Confusion Matrix (TP / FP / TN / FN) | `126 / 9 / 75 / 0` |
| Mean / P95 / P99 Latency (offline tool loop) | `0.370 ms / 0.681 ms / 0.886 ms` |
| Avg Tokens / Event | `983.3` |
| Estimated Cost per 1,000 Events | `\$0.5125` |
| Avg Tool Calls / Event | `5.17` |

## Exposed Prometheus Metrics

- `triage_events_consumed_total{source_type}`
- `triage_alerts_produced_total{severity, category, is_suspicious}`
- `triage_errors_total{stage}`
- `triage_latency_seconds` (histogram)
- `triage_priority_score` (histogram)
- `triage_tool_calls_total{tool_name, status}`
- `triage_tool_latency_seconds{tool_name}` (histogram)
- `triage_llm_tokens_total{provider, token_type}`
- `triage_llm_cost_usd_total{provider}`
- `triage_cost_per_1k_events_usd{provider}`
- `triage_eval_precision`, `triage_eval_recall`, `triage_eval_f1`, `triage_eval_latency_p95_ms`
