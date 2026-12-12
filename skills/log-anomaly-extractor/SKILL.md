# Skill: log-anomaly-extractor

- **Name:** `log-anomaly-extractor`
- **Version:** `1.0.0`
- **Description:** Extracts 5xx error spikes and compresses raw synthetic service logs into a bounded anomaly summary with real measured Context Engineering metrics.

## Purpose
Reduce thousands of raw synthetic JSON log lines into a compact, deterministic anomaly summary while correlating pre-deploy and post-deploy error ratios from `Metrics-MCP`.

## Inputs
- `incident_id`: Active incident identifier.
- `service_id`: Target synthetic service (e.g., `checkout-api`).
- `endpoint`: Suspected endpoint (e.g., `/api/v1/orders`).
- Optional drill flags: `simulate_logs_503`, `simulate_metrics_outage`.

## Instructions
1. Request logs via `ToolGuard` using `read_synthetic_logs` and metrics using `read_synthetic_metrics`.
2. If `Logs-MCP` raises a 503 outage, retry up to 2 times with bounded exponential backoff (0.05s, 0.1s), log each retry attempt, and continue with available metrics while marking `evidence_completeness="PARTIAL"`.
3. If `Metrics-MCP` raises an outage, preserve log evidence and mark metrics missing without fabricating error rates or latencies.
4. If both `Logs-MCP` and `Metrics-MCP` fail, abort safely (`SAFETY_ABORTED`) and escalate via `OpsNotify-MCP`.
5. Filter logs for 5xx errors on the target endpoint, extract the dominant error type, message, stack trace, and commits seen.
6. Compute real measured Context Engineering stats (`raw_record_count`, `filtered_record_count`, `raw_bytes`, `summary_bytes`, `compression_ratio`, and `chars // 4` token estimates).

## Expected Output
A typed `TelemetryOutput` Pydantic object containing anomaly summary, metrics summary (or `None` if unavailable), `evidence_completeness` (`COMPLETE`, `PARTIAL`, or `NONE`), `confidence_level`, `missing_evidence`, and measured `ContextEngineeringStats`.

## Safety Restrictions
- Read-only telemetry access via `ToolGuard` only.
- Never fabricate missing log lines, error ratios, latencies, or token counts.
- Never pass raw logs into synthetic Memory.

## Failure Handling
- Transient `Logs-MCP` 503 -> 2 bounded retries, then degrade gracefully to `PARTIAL` evidence with lowered confidence.
- `Metrics-MCP` outage -> degrade gracefully to `PARTIAL` evidence with metrics explicitly listed in `missing_evidence`.
- Dual outage (both Logs and Metrics unavailable) -> halt investigation, return `evidence_completeness="NONE"`, trigger `SAFETY_ABORTED` and `OpsNotify-MCP` escalation.
