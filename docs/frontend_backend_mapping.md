# Frontend-to-Backend API Mapping (`app/static/index.html` ↔ `app/main.py`)

This document maps every UI component in Custodian's single-page web UI to the actual, verified FastAPI endpoints, headers, request models, and response models in `app/main.py`.

> **Security Note:** The frontend NEVER hardcodes approver or admin credentials into JavaScript. Operator/Admin keys are entered by the human operator in the UI's Operator Session bar (stored only in browser `sessionStorage` for the current tab, never in source code) and sent via `X-Approver-Key` / `X-Admin-Key` headers to the **TrueForge-Compatible Approval Adapter (Round 1 Standalone)**. Production deployments enforce external RBAC/SSO.

---

## Endpoint Inventory

| UI Component | Method & Path | Auth / Headers | Request Schema | Actual Response Schema (Key Fields) |
|---|---|---|---|---|
| **Health & Service Status** | `GET /health` | None | — | `{status, environment, approval_adapter, approval_adapter_notice, interfaces, expiry_service_running}` |
| **Trigger Incident Alert + Failure Drills** | `POST /api/triage` | Optional `X-Initiator-Key` | `TriageRequest`: `{scenario_id, simulate_logs_503, simulate_metrics_outage, simulate_sandbox_failure, simulate_llm_error}` | `TriageResponse`: `{incident, approval_challenge (token-free), telemetry, forensics, verification, narrative, llm_fallback_used}` |
| **Dashboard & Incident Selector** | `GET /api/incidents` | None | — | `{incidents: Incident[]}` where each `Incident` has `{incident_id, scenario_id, service_id, title, severity, signature, initiated_by, state, created_at}` |
| **Incident Detail** | `GET /api/incidents/{incident_id}` | None | — | `Incident` |
| **Live 7-Step Execution Timeline** | `GET /api/incidents/{incident_id}/timeline` | None | — | `{incident_id, events: AuditEvent[]}` where each `AuditEvent` has `{event_id, incident_id, timestamp, event_type, from_state, to_state, actor, details}` |
| **4-Block Incident Report** | `GET /api/incidents/{incident_id}/report` | None | — | `FinalReport`: `{environment, approval_adapter, evidence_interfaces, incident, final_state, evidence, verification, proposed_action, human_decision, rejection_category, rejection_reason, remediation_outcome, timings, audit_trail, confirmed_facts, hypotheses, missing_evidence, confidence_level, verification_result, actions_performed, actions_not_performed, context_engineering, prior_human_rejections, narrative, llm_fallback_used}` |
| **Compulsory Human Approval Gate (Fetch Challenge)** | `GET /api/approvals/{incident_id}` | **Required** `X-Approver-Key` (distinct from `initiated_by`) | — | `ApprovalRequest`: `{adapter, adapter_notice, incident_id, proposed_action, target_service, approval_token, issued_at, expires_at, timeout_sec}` |
| **APPROVE REVERT Button** | `POST /api/incidents/{incident_id}/approve` | **Required** `X-Approver-Key` | `ApprovalSubmission`: `{incident_id, proposed_action, target_service, approval_token}` | `FinalReport` (HTTP 200 on success; 400 invalid/expired; 401/403 auth/self-approval; 409 conflict/replay; 429 lockout) |
| **REJECT & KEEP READ-ONLY Button** | `POST /api/incidents/{incident_id}/reject` | **Required** `X-Approver-Key` | `RejectionSubmission`: `{incident_id, proposed_action, target_service, approval_token, category, reason}` | `FinalReport` (HTTP 200 on success; 400 invalid reason/token; 401/403 auth; 409 conflict) |
| **Simulated Deployment Target Status** | `GET /api/target` | None | — | `{label, service_id, deployed_commit, read_only, write_count, history}` |
| **Synthetic Memory Drawer** | `GET /api/memory` | None | — | `{entries: MemoryRecord[], recovery: MemoryRecoveryInfo | null}` |
| **OpsNotify Escalations Drawer** | `GET /api/notifications` | None | Optional `?incident_id=` | `{interface, notifications: EscalationRecord[]}` |
| **Reset Simulated Environment** | `POST /api/reset` | **Required** `X-Admin-Key` | — | `{incidents_cleared, memory_removed, notifications_removed}` |

---

## Error Schema Contract

All backend errors return consistent JSON without leaking stack traces, token hashes, or host filesystem paths:
```json
{
  "error": "error_code",
  "detail": "human-readable message"
}
```
Handled HTTP codes in the UI: `400`, `401`, `403`, `404`, `409`, `422`, `429`, `500`.
