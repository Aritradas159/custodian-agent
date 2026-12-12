# CUSTODIAN — Autonomous Incident Triage and Human-Approved Remediation Agent

> **Diagnose with evidence. Remediate with approval.**

**Hackathon:** Code Relay 5.0, IIT Bhubaneswar  
**Track:** Web2 — Agentic AI × TrueFoundry | **Sub-track:** 04 — Incident Response Agent  
**Team:** `helloworld`

> **SIMULATION MODE NOTICE:** This Round 1 prototype runs 100% against synthetic logs, synthetic metrics, a simulated Git repository, and synthetic Memory. Zero real production systems, zero real GitHub calls, zero real credentials, and zero PII are used.

---

## A. Project Overview

**Custodian** is an incident-response agent built to compress noisy 5xx outages into verified, evidence-backed root-cause reports while enforcing a **hard, deterministic human-approval boundary** before any remediation executes.

---

## B. Problem & Solution

During high-severity outages (such as a `/api/v1/orders` 5xx spike on `checkout-api`), on-call engineers waste critical minutes sifting through thousands of log lines, correlating recent deploys, checking whether a prior rollback was rejected, and verifying whether a rollback is safe.

Custodian solves this through a deterministic 7-step workflow:
1. **Specialist Sub-Agents collaborate** across telemetry compression, commit forensics + Memory recall, and executable rollback verification.
2. **Compulsory Human Approval Gate** hard-pauses every verified incident at `AWAITING_HUMAN_APPROVAL` with single-use SHA-256 hashed tokens, initiator/approver separation, 600-second automatic expiry, and execution-time policy revalidation.
3. **Resilient Failure Recovery** degrades gracefully on `Logs-MCP` 503s (2 bounded retries), refuses to fabricate missing `Metrics-MCP` data, aborts safely (`SAFETY_ABORTED`) on sandbox failures or dual outages, and escalates via `OpsNotify-MCP`.
4. **Full Auditability** records every state transition, loaded `SKILL.md`, `ToolGuard` check, approval decision, and exact backend UTC timing.

---

## C. Architecture Diagram

```mermaid
flowchart TD
    UI["FastAPI Web UI (GET /)"] -->|POST /api/triage| ORCH["7-Step Orchestrator"]
    ORCH --> S1["1. Incident Trigger & State Machine"]
    S1 --> S2["2. Telemetry Sub-Agent\n(log-anomaly-extractor)"]
    S2 --> S3["3. Forensics Sub-Agent\n(commit-blast-correlator)"]
    S3 --> S4["4. Verification Sub-Agent\n(sandbox-rollback-verifier)"]

    S2 -.->|via ToolGuard| LOGS["Simulated MCP: Logs-MCP"]
    S2 -.->|via ToolGuard| MET["Simulated MCP: Metrics-MCP"]
    S3 -.->|via ToolGuard| GIT["Simulated MCP: GitHub-MCP"]
    S3 -.->|via ToolGuard| MEM["Synthetic Memory (JSON)"]
    S4 -.->|via ToolGuard| SUB["Allowlisted Isolated Subprocess Verifier"]

    S4 -->|Verification FAILED| ABORT["SAFETY_ABORTED"]
    ABORT --> OPS["Simulated MCP: OpsNotify-MCP"]

    S4 -->|Verification PASSED| GATE["5. Compulsory Human Approval Gate\nTrueForge-Compatible Approval Adapter\n(Round 1 Standalone)"]
    GATE -->|Approved by distinct human| S6["6. Controlled Remediation\n(Single-Use + Global Target Lock)"]
    GATE -->|Rejected or 600s Timeout| ESC["ESCALATED (Target Read-Only)"]
    ESC --> OPS
    ESC --> MEM

    S6 --> S7["7. Final 4-Block Report & Memory Update"]
    S7 --> MEM
    S1 <--> DB["SQLite State Store (Optional /data volume)"]
```

---

## D. TrueForge Capability Mapping

| Capability | Round 1 Standalone Implementation | Genuine Hosted TrueForge? | Proposed Round 2 Integration |
|---|---|---|---|
| **1. Tool Approval** | `TrueForge-Compatible Approval Adapter (Round 1 Standalone)` (`app/approval_adapter.py` + `app/state_machine.py`) | No (standalone adapter) | Hosted TrueForge Tool Approval harness + production RBAC/SSO |
| **2. Sub-Agents** | 3 typed Python sub-agents (`telemetry.py`, `forensics.py`, `verifier.py`) orchestrated sequentially | No (local Python) | Managed TrueForge sub-agent runtime with distributed tracing |
| **3. Memory** | Atomic `Synthetic Memory` JSON store (`app/memory_store.py`) with strict allowlist & corruption salvage | No (local file/volume) | TrueForge managed memory store with same zero-PII schema |
| **4. Context Engineering** | Real measured byte/ratio compression on 2,500 logs + `chars // 4` token estimates | No (local measurement) | TrueForge context-window telemetry & live tokenizer metrics |
| **5. MCP Tools & Skills** | `Simulated MCP Interfaces` (`Logs-MCP`, `Metrics-MCP`, `GitHub-MCP`, `OpsNotify-MCP`), `ToolGuard`, 3 runtime-loaded `skills/*/SKILL.md` | No (simulated MCPs) | Live read-only observability, GitHub, and PagerDuty/Slack MCP servers |
| **6. Sandboxed Code Execution** | `Allowlisted Isolated Subprocess Verifier — Railway-safe; Daytona proposed for Round 2` | No (subprocess only) | Ephemeral Daytona container/VM sandbox (network-disabled) |

See [docs/trueforge_integration.md](docs/trueforge_integration.md) and [docs/frontend_backend_mapping.md](docs/frontend_backend_mapping.md) for full details.

---

## E. Quickstart

```bash
cd custodian-agent
python -m venv .venv

# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt

# Run locally (100% deterministic — zero API keys required)
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** in your browser.

For standalone local testing in the UI header bar (development-only keys, never hardcoded in JS):
- Approver 1 key: `dev-approver-oncall-1-key`
- Approver 2 key: `dev-approver-oncall-2-key`
- Admin key (for Reset): `dev-admin-recovery-key`

Run the complete test suite:
```bash
pytest -v
```

---

## F. TrueForge Local Harness Note

- The official TrueForge harness can be explored via `npx @truefoundry/trueforge@latest`.
- Custodian's three playbooks under `skills/*/SKILL.md` follow a structured skill format (`Name`, `Version`, `Description`, `Purpose`, `Inputs`, `Instructions`, `Expected Output`, `Safety Restrictions`, `Failure Handling`) and are loaded at runtime into the audit trail.
- All MCP interfaces in Round 1 are **Simulated MCP Interfaces** designed to mirror live MCP tool contracts behind `ToolGuard`.
- Replacing `StandaloneApprovalAdapter` and simulated MCPs with live hosted TrueForge Tool Approval, Daytona sandboxes, and production MCP servers is scoped for Round 2.

---

## G. Railway Deployment Guide

1. Push `custodian-agent/` to GitHub (ensure `.env` is never committed).
2. Create a new Railway project and deploy from the GitHub repository (Railway detects `Dockerfile` and `railway.json`).
3. Configure environment variables in Railway:
   - `MEMORY_PATH=/data/memory.json`
   - `NOTIFICATIONS_PATH=/data/notifications.json`
   - `STATE_DB_PATH=/data/custodian_state.db`
   - `APPROVAL_TIMEOUT_SEC=600`
   - `CUSTODIAN_APPROVER_KEY=<your-dev-approver-key>`
   - `CUSTODIAN_ADMIN_KEY=<your-dev-admin-key>`
   - Optional: `LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL` (leave blank for deterministic mode).
4. Add a **Persistent Volume** and mount it at `/data`.
5. Set the service to **1 replica** (single-replica deployment recommended for SQLite + local file locking).
6. Verify `GET /health` returns HTTP 200 with `"status": "ok"`.
7. Open the Railway public URL to use the Custodian dashboard.

> **Sandbox Note on Railway:** Standard Railway containers do not provide privileged nested Docker sandboxing. Round 1 therefore uses the **Allowlisted Isolated Subprocess Verifier** (fixed pre-written script, `TemporaryDirectory`, `env={"PYTHONNOUSERSITE": "1"}`, 5s timeout); full Daytona sandboxing is proposed for Round 2.

---

## H. Demo Walkthrough

1. **Happy Path (Triage → Human Approval → Simulated Revert):**
   - Click **Trigger Incident Alert** (all drill boxes unchecked).
   - Observe the 7-step timeline pause at **Step 5: Human Approval Gate** (`AWAITING_HUMAN_APPROVAL`).
   - Enter `X-Approver-Key` in the top bar → click **Load Operator Challenge** → click **APPROVE REVERT**.
   - Verify `checkout-api` rolls back from `a9f3c2d` to `7b1e4f0` (`writes=1`) and inspect all 4 Report Blocks.
2. **Logs-MCP 503 Recovery:**
   - Check **Simulate Logs-MCP 503 Outage** → click **Trigger Incident Alert**.
   - Observe 2 bounded retries in the timeline, amber **PARTIAL EVIDENCE** banner, lowered confidence (`MEDIUM`), and `OpsNotify-MCP` escalation.
3. **Sandbox Verification Failure (Safety Abort):**
   - Check **Simulate Sandbox Verification Failure** → click **Trigger Incident Alert**.
   - Observe immediate transition to `SAFETY_ABORTED` + `OpsNotify-MCP` escalation; the approval gate is **never** shown.
4. **Human Rejection & Subsequent Memory Recall:**
   - Reset (or trigger a fresh incident), load operator challenge, enter a rejection reason (e.g., `"Defer rollback during peak checkout window"`), and click **REJECT & KEEP READ-ONLY**.
   - Verify target stays read-only (`writes=0`), escalation appears in **OpsNotify**, and entry appears in **Synthetic Memory**.
   - Trigger a second incident: **Forensics** retrieves and surfaces Run 1's exact rejection reason from Synthetic Memory.

---

## I. Safety & Threat Model

- **100% Synthetic Execution:** Zero production network calls, zero real Git/cloud credentials.
- **Hard Approval Boundary:** Remediation can only run from `AWAITING_HUMAN_APPROVAL` with matching `incident_id`, `proposed_action`, `target_service`, single-use SHA-256 hashed token, and `now < expires_at`.
- **Anti-Self-Approval:** `/api/triage` never returns raw tokens; initiators cannot retrieve tokens or approve their own incidents (HTTP 403).
- **Cross-Incident Idempotency:** Global target execution lock + execution-time policy revalidation reject duplicate/no-op rollbacks (HTTP 409).
- **Tool Allowlisting:** `ToolGuard` restricts sub-agents to 9 allowlisted tools and blocks host paths and shell/Python execution payloads.
- **Zero-PII Synthetic Memory:** Strict Pydantic allowlist (`extra="forbid"`) rejects emails, IPs, phones, GitHub/AWS/Bearer/JWT/private-key secrets, identifiable names, and raw log payloads.

---

## J. Known Limitations

- **Standalone Approval Adapter:** Development-only key mapping, not genuine hosted TrueForge Tool Approval or production IAM/OIDC.
- **Simulated MCPs:** All observability, Git, and OpsNotify interfaces are local synthetic implementations.
- **Subprocess Isolation:** Uses an allowlisted isolated subprocess, not OS-level container/Daytona isolation.
- **Token Estimates:** Context Engineering token counts are `characters ÷ 4` estimates, not live tokenizer output.
- **Python 3.12 Runtime:** Code is statically Python 3.12-compatible and `Dockerfile` targets `python:3.12-slim`, but local tests were executed on Windows Python 3.15.2 (Python 3.12 runtime execution is unverified locally until built in Docker/Railway).
