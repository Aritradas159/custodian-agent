# Skill: commit-blast-correlator

- **Name:** `commit-blast-correlator`
- **Version:** `1.0.0`
- **Description:** Correlates detected telemetry anomalies against simulated Git commit history and prior synthetic Memory records to produce ranked root-cause hypotheses.

## Purpose
Identify the most likely culprit commit (e.g., `a9f3c2d`) by matching stack traces, changed files, and deployment timestamps, while surfacing prior human decisions and rejection reasons from synthetic Memory.

## Inputs
- `incident_id`: Active incident identifier.
- `incident_signature`: Deterministic synthetic signature for Memory lookup.
- `service_id`: Target synthetic service.
- `telemetry`: Typed `TelemetryOutput` produced by the Telemetry sub-agent.

## Instructions
1. Query `GitHub-MCP` via `ToolGuard` using `read_simulated_commits` to fetch deployment history, HEAD commit metadata, diff, and rollback target.
2. Query synthetic Memory via `ToolGuard` using `read_synthetic_memory` for prior incidents matching `incident_signature`.
3. Correlate error timestamps, commits seen in 500 logs, and stack-trace files against the deployed commit diff (`a9f3c2d` / `checkout/pricing.py` / `apply_discount` / `tier_rate`).
4. Surface every prior human rejection reason from synthetic Memory explicitly in `prior_human_rejections` and `memory_references`.
5. Produce ranked hypotheses containing `description`, `supporting_evidence`, `contradicting_evidence`, `confidence_classification`, `related_commit`, and `memory_references`.

## Expected Output
A typed `ForensicsOutput` Pydantic object containing ranked hypotheses, suspected culprit commit, rollback candidate commit, surfaced prior human rejection reasons, and supporting/contradicting evidence.

## Safety Restrictions
- Strictly read-only Git and Memory queries via `ToolGuard`.
- Treat synthetic Memory strictly as supporting context — never as unquestioned truth and never as pre-authorization for remediation.
- Never initiate a `git revert` or approval bypass.

## Failure Handling
- If `telemetry` is `PARTIAL`, record missing evidence as contradicting/limiting context and lower hypothesis confidence accordingly.
- If synthetic Memory is empty or unavailable, continue with Git + telemetry evidence and note no prior memory matches.
- If no culprit commit can be correlated, return `UNVERIFIED` / low-confidence hypotheses without proposing an unsafe rollback.
