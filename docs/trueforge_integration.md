# Custodian × TrueForge Integration Mapping

**Project:** Custodian — Autonomous Incident Triage and Human-Approved Remediation Agent  
**Hackathon:** Code Relay 5.0, IIT Bhubaneswar | Track: Web2 — Agentic AI × TrueFoundry (Sub-track 04) | Team: `helloworld`

> **Honest Labelling Notice:** Round 1 runs 100% locally in a simulated environment using standalone adapters (`TrueForge-Compatible Approval Adapter (Round 1 Standalone)` and `Simulated MCP Interfaces`). No live TrueForge hosted harness, Daytona sandbox, or production MCP servers are invoked in Round 1.

---

## 1. Capability Mapping (6 Core Capabilities)

| Custodian Capability | Round 1 Standalone Implementation (Verified Locally) | Proposed Round 2 Live Integration |
|---|---|---|
| **1. Tool Approval** | `app/approval_adapter.py` (`ApprovalAdapter` ABC + `StandaloneApprovalAdapter`) & `app/state_machine.py` hard approval boundary (`AWAITING_HUMAN_APPROVAL`, single-use SHA-256 hashed tokens, 600s expiry, anti-self-approval, global target execution lock). | Replace `StandaloneApprovalAdapter` with TrueForge's hosted Tool Approval harness and production RBAC/SSO identity provider so initiator and approver identities are enforced externally. |
| **2. Sub-Agents** | 3 specialist Python sub-agents in `app/subagents/` (`telemetry.py`, `forensics.py`, `verifier.py`) with typed Pydantic I/O, orchestrated sequentially by `app/orchestrator.py`. | Register each specialist as a managed TrueForge sub-agent workflow with isolated per-agent tool scopes and distributed tracing. |
| **3. Memory** | `app/memory_store.py` atomic JSON store (`MEMORY_PATH`, default `./data/memory.json`; `/data/memory.json` on Railway Volume) with strict Pydantic allowlist (`extra="forbid"`), PII/raw-log rejection, partial-corruption salvage, and file locking. | Back the same strict `MemoryRecord` schema with TrueForge's managed memory store or persistent encrypted store while preserving zero-PII allowlisting. |
| **4. Context Engineering** | `app/subagents/telemetry.py` compresses 2,500 synthetic log records into a bounded anomaly summary and computes real measured byte reduction, compression ratio, and `chars // 4` token estimates. | Feed compressed summaries into TrueForge's context-window manager and gateway telemetry to monitor real prompt token usage. |
| **5. MCP Tools & Skills** | `app/simulated_mcp.py` (`Logs-MCP`, `Metrics-MCP`, `GitHub-MCP`), `app/mcp_tools/opsnotify_mcp.py` (`OpsNotify-MCP`), `app/tool_guard.py` (central allowlist), and 3 runtime-loaded `skills/*/SKILL.md` playbooks. | Swap simulated MCP adapters for live read-only observability MCP servers (e.g., Loki/Datadog/Prometheus), scoped GitHub MCP, and PagerDuty/Slack OpsNotify MCP behind the same `ToolGuard` policy. |
| **6. Sandboxed Execution** | `app/subagents/verifier.py`: `"Allowlisted Isolated Subprocess Verifier (Railway-safe; Daytona sandbox proposed for Round 2)"` running only a fixed allowlisted Python script in a `TemporaryDirectory` with stripped env (`PYTHONNOUSERSITE=1`) and 5s timeout. | Execute verification inside an ephemeral Daytona sandbox (network-disabled container/VM) with read-only repo checkout and strict CPU/memory/time quotas. |

---

## 2. Deterministic Safety Boundary

Across both Round 1 and Round 2, all safety-critical decisions remain **100% deterministic backend code**:
- State transitions (`CREATED -> TRIAGING -> VERIFYING -> AWAITING_HUMAN_APPROVAL -> APPROVED_EXECUTING -> COMPLETED | REJECTED/TIMED_OUT -> ESCALATED | SAFETY_ABORTED`).
- Tool allowlisting (`ToolGuard`).
- Approval token hashing, expiry, single-use enforcement, and execution-time policy revalidation.
- Optional LLM calls (`app/llm_client.py`) may only enrich narrative wording and can never approve, execute, or bypass remediation gates.

---

## 3. Known Limitations in Round 1

1. **Standalone Auth Adapter:** `StandaloneApprovalAdapter` uses development-only static key mappings, not production IAM/OIDC or live TrueForge Tool Approval.
2. **In-Memory Incident State:** Active incident state and audit timelines live in process memory (only synthetic Memory persists to disk); multi-worker deployments would require shared state.
3. **Subprocess Isolation vs. Container Sandbox:** The Round 1 verifier uses an isolated subprocess with stripped environment and strict timeout on an allowlisted script — not OS-level container/Daytona isolation.
4. **Simulated Telemetry & Git:** All 2,500 logs, metrics, commits, and reverts are synthetic and deterministic; zero external production systems are touched.
