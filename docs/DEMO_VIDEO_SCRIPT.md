# Custodian — Three-Minute Demo Video Script

**Maximum Duration:** 3:00 (180 seconds)  
**Target Audience:** Code Relay 5.0 Judges (Track: Web2 — Agentic AI × TrueFoundry)  
**Team:** `helloworld`

---

## Pre-Recording Checklist

1. Open the deployed Railway URL (or `http://127.0.0.1:8000` if using backup procedure).
2. Confirm the red **SIMULATION MODE** banner is visible at the top.
3. Have your `X-Approver-Key` and `X-Admin-Key` ready to paste (do not hardcode them; paste into the password-masked header inputs).
4. Click **Reset Simulated Environment** before starting so the dashboard starts cleanly at `0` incidents and `checkout-api` is at culprit commit `a9f3c2d`.

---

## Shot-by-Shot Timeline (3:00 Max)

| Time | Screen / Transition | Action | Narration Script |
|---|---|---|---|
| **0:00–0:15** | Full dashboard view (dark theme) | Point cursor to **CUSTODIAN** header, **SIMULATION MODE** banner, and KPI bar (`checkout-api` at `a9f3c2d`, `READ-ONLY`). | *"Hi judges, we're Team helloworld presenting Custodian — an autonomous incident triage and human-approved remediation agent. Everything runs in Simulation Mode with synthetic telemetry, simulated MCP interfaces, and zero production connections."* |
| **0:15–0:35** | Top Control Bar → click **Trigger Incident Alert** | Click **Trigger Incident Alert** (all drill checkboxes off). Wait for incident ID toast and dashboard update. | *"Let's simulate a checkout-api `/api/v1/orders` 5xx spike. Clicking Trigger Incident Alert launches our 7-step deterministic orchestrator."* |
| **0:35–1:00** | Live 7-Step Timeline + Block 1 & Block 2 | Scroll slightly to show steps 1–4 green and step 5 amber (`AWAITING_HUMAN_APPROVAL`). Highlight loaded `SKILL.md` events, Block 2 Context Engineering (`2500` logs compressed >100x, `Estimated tokens (characters ÷ 4)`), and Block 1 diff for `a9f3c2d`. | *"All three sub-agents run through our central ToolGuard and load their runtime `SKILL.md` playbooks. Telemetry compresses 2,500 synthetic logs into a compact anomaly summary. Forensics correlates the spike to culprit commit `a9f3c2d`, where `apply_discount` reads a missing `tier_rate` key."* |
| **1:00–1:20** | Block 3 (Verification) + Approval Gate | Highlight Block 3 (`PASSED`, exit code 0, actual stdout, and honest label *"Allowlisted Isolated Subprocess Verifier — Railway-safe; Daytona proposed for Round 2"*). | *"Before asking a human, our isolated subprocess verifier reproduces the genuine `TypeError` on `a9f3c2d` and proves rollback `7b1e4f0` passes cleanly. Execution then hard-pauses at `AWAITING_HUMAN_APPROVAL` — zero writes have occurred."* |
| **1:20–1:45** | Compulsory Human Approval Gate | Paste `X-Approver-Key` into header input → click **Load Operator Challenge** → show live countdown and exact proposed action `git revert a9f3c2d` → click **APPROVE REVERT**. | *"The triage response never exposes the approval token, preventing self-approval. As a separate authenticated operator via our TrueForge-Compatible Approval Adapter, I load the single-use challenge with a live backend countdown and click APPROVE REVERT."* |
| **1:45–2:10** | Dashboard target badge + Block 4 | Show `checkout-api` updated to `7b1e4f0` (`READ-ONLY · writes=1`), Block 4 **Actions Performed** vs **Actions Not Performed**, and exact timings (`investigation_duration_sec` excluding human wait). | *"Custodian executes the simulated revert exactly once under a global target lock, re-locks the target read-only, and generates our 4-block report separating confirmed facts, hypotheses, actions performed, and exact timings excluding human wait."* |
| **2:10–2:40** | Failure Drill (Logs-MCP 503 or Rejection + Memory Recall) | Click **Reset Simulated Environment** (with `X-Admin-Key`). Check **Simulate Logs-MCP 503 Outage** → click **Trigger Incident Alert** → show amber **PARTIAL EVIDENCE** banner and 2 retries in timeline; then click **Load Operator Challenge**, enter rejection reason `"Defer rollback during peak traffic"`, click **REJECT & KEEP READ-ONLY**. | *"Now watch failure recovery: with Logs-MCP returning 503, Custodian retries twice, degrades cleanly to PARTIAL EVIDENCE without fabricating logs, and lowers confidence. If I reject the rollback with a reason, the target stays read-only, OpsNotify escalates, and the sanitized reason is stored in Synthetic Memory."* |
| **2:40–3:00** | Bottom Tabs: Synthetic Memory & OpsNotify | Switch between **Synthetic Memory** and **OpsNotify Escalations (Simulated)** tabs, then end on the full dashboard. | *"On any future matching incident, Forensics automatically retrieves and surfaces that prior human rejection from Synthetic Memory. Every decision, tool call, and failure is deterministically audited. Thank you!"* |

---

## Backup Demonstration Procedure (If Public Railway URL Is Unavailable)

1. Open a terminal in `custodian-agent/`:
   ```bash
   .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```
2. Open `http://127.0.0.1:8000` in the browser and state transparently: *"Running on local Uvicorn fallback while Railway recovers."*
3. Follow the exact same 3-minute timeline above.
4. Show `pytest -v` passing all tests at the end if needed.
