# CUSTODIAN
### Autonomous Incident Triage and Human-Approved Remediation Agent

**Diagnose with evidence. Remediate with approval.**

![Python](https://img.shields.io/badge/Python-3.12%2B-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688)
![Agentic AI](https://img.shields.io/badge/AI-Agentic%20AI-purple)
![Status](https://img.shields.io/badge/Status-Round%201%20Prototype-orange)
![Environment](https://img.shields.io/badge/Environment-100%25%20Synthetic-red)

**Hackathon:** Code Relay 5.0 — IIT Bhubaneswar  
**Track:** Web2 — Agentic AI × TrueFoundry  
**Sub-track:** 04 — Incident Response Agent  
**Team:** helloworld

---

> [!IMPORTANT]
> **SIMULATION MODE**
>
> This Round 1 prototype operates entirely in a synthetic environment. All logs, metrics, repository history, incidents, and remediation actions are simulated.
>
> No production infrastructure, real GitHub repositories, real cloud credentials, or personally identifiable information are used.

---

## 1. Overview

Custodian is an autonomous incident-response agent designed to investigate software incidents, identify probable root causes, verify potential remediation actions, and generate evidence-backed incident reports.

It transforms noisy incident telemetry into structured, actionable intelligence through a coordinated workflow involving specialist sub-agents.

Unlike fully autonomous remediation systems, Custodian enforces a deterministic human-approval boundary before executing any simulated remediation.

**Its central principle is simple:**

- Investigate autonomously.
- Verify using evidence.
- Request human approval.
- Remediate only when authorised.
- Record every important decision.

---

## 2. The Problem

During a high-severity production incident, such as a sudden HTTP 5xx spike affecting `checkout-api`, engineers must:

- Analyse thousands of log records.
- Correlate errors with service metrics.
- Investigate recent code changes and deployments.
- Recall previous incidents and rejected remediation attempts.
- Determine whether a rollback is safe.
- Communicate findings and document the response.

These activities consume valuable time during critical incidents.

Custodian addresses this problem by coordinating specialised agents to perform investigation, evidence correlation, verification, and reporting through a single workflow.

---

## 3. How Custodian Works

Custodian follows a deterministic seven-step incident-response workflow.

| Step | Component | Responsibility |
|---|---|---|
| 1 | Incident Trigger | Receives and creates a synthetic incident |
| 2 | Telemetry Sub-Agent | Analyses logs, metrics, and error patterns |
| 3 | Forensics Sub-Agent | Correlates commits, deployment history, and Memory |
| 4 | Verification Sub-Agent | Reproduces the issue and validates the rollback target |
| 5 | Human Approval Gate | Pauses execution until an authorised operator decides |
| 6 | Simulated Remediation | Executes the approved simulated rollback |
| 7 | Report & Memory | Generates the incident report and records the outcome |

### Architecture

```mermaid
flowchart TD
    A[Incident Alert] --> B[Custodian Orchestrator]

    B --> C[Telemetry Sub-Agent]
    C --> D[Logs-MCP]
    C --> E[Metrics-MCP]

    B --> F[Forensics Sub-Agent]
    F --> G[Simulated GitHub-MCP]
    F --> H[Synthetic Memory]

    B --> I[Verification Sub-Agent]
    I --> J[Allowlisted Subprocess Verifier]

    D --> K[Evidence Correlation]
    E --> K
    G --> K
    H --> K
    J --> K

    K --> L{Human Approval Gate}

    L -->|Approved| M[ToolGuard Policy Validation]
    M --> N[Simulated Remediation]
    N --> O[Incident Report and Memory]

    L -->|Rejected| P[Read-Only Outcome]
    J -->|Verification Failure| Q[Safety Abort]

    P --> O
    Q --> O
```

---

## 4. Core Capabilities

### Specialist Sub-Agents

Three specialised Python sub-agents collaborate during incident investigation.

**Telemetry Sub-Agent**
- Analyses synthetic log records.
- Identifies error patterns and anomalies.
- Correlates log evidence with metrics.
- Compresses noisy telemetry into relevant context.

**Forensics Sub-Agent**
- Examines simulated repository history.
- Identifies potentially problematic commits.
- Correlates code changes with incident evidence.
- Retrieves relevant historical decisions from synthetic Memory.

**Verification Sub-Agent**
- Reproduces the suspected bug.
- Validates the proposed rollback target.
- Uses an allowlisted isolated subprocess.
- Reports verification results before approval.

### Human Approval Gate

Custodian does not automatically execute remediation after identifying a probable root cause.

Every verified incident pauses at:

`AWAITING_HUMAN_APPROVAL`

The approval mechanism includes:

- Single-use SHA-256-hashed approval tokens.
- Initiator and approver separation.
- A configurable approval timeout (600 seconds by default).
- Execution-time policy revalidation.
- Cross-incident target execution locking.
- Rejection and expiry handling.

### Failure Recovery

Custodian includes controlled failure-handling mechanisms:

| Failure | Expected behaviour |
|---|---|
| Logs-MCP 503 | Two bounded retries |
| Missing Metrics-MCP data | No fabricated metric evidence |
| Simultaneous telemetry outages | Safe abort |
| Verification failure | `SAFETY_ABORTED` |
| Human rejection | Remediation prevented |
| Approval expiry | Approval cannot be executed |
| LLM failure | Deterministic fallback |

Failure outcomes are recorded and can trigger simulated OpsNotify-MCP escalation.

### Auditability

The system records:

- Incident state transitions.
- Sub-agent execution events.
- Runtime-loaded Skills.
- ToolGuard checks.
- Approval decisions.
- Verification results.
- Backend UTC timestamps.
- Remediation outcomes.

---

## 5. TrueForge Capability Mapping

The Round 1 prototype implements standalone equivalents of the required capabilities. It does not claim to be a live hosted TrueForge integration.

| Capability | Round 1 Implementation | Hosted TrueForge Integration |
|---|---|---|
| Tool Approval | Standalone approval adapter with policy checks | Not integrated |
| Sub-Agents | Three typed Python sub-agents | Not integrated |
| Memory | Synthetic JSON Memory store | Not integrated |
| Context Engineering | Measured byte compression and estimated token counts | Not integrated |
| MCP Tools & Skills | Simulated MCP interfaces and three runtime-loaded Skills | Not integrated |
| Sandboxed Code Execution | Allowlisted isolated subprocess verifier | Not integrated |

### Proposed Round 2 Integration

- Hosted TrueForge Tool Approval with production-grade identity and access management.
- Managed TrueForge sub-agent runtime.
- Managed persistent Memory.
- Live context-window and tokenizer measurements.
- Read-only observability and repository MCP servers.
- Daytona-based ephemeral execution sandboxing.

For detailed implementation information, see:

- [`docs/trueforge_integration.md`](docs/trueforge_integration.md)
- [`docs/frontend_backend_mapping.md`](docs/frontend_backend_mapping.md)

---

## 6. Technology Stack

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI |
| Frontend | HTML, Tailwind CSS, Vanilla JavaScript |
| Data Validation | Pydantic |
| HTTP Client | HTTPX |
| Agent Orchestration | Custom Python orchestrator |
| MCP Interfaces | Simulated MCP adapters |
| Skills | Runtime-loaded Markdown Skill files |
| Memory | Synthetic JSON storage |
| State Persistence | SQLite |
| Verification | Allowlisted isolated subprocess |
| Testing | Pytest |
| Containerisation | Docker |
| Deployment | Railway |

The system operates deterministically without requiring an external LLM API key.

An optional LLM integration can enrich narrative output, with deterministic fallback behaviour.

---

## 7. Quickstart

### Prerequisites

- Python 3.12 or compatible Python runtime.
- Git.
- pip.

### Clone the repository

```bash
git clone https://github.com/Aritradas159/custodian-agent.git
cd custodian-agent
```

### Create a virtual environment

**Windows:**

```cmd
python -m venv .venv
.venv\Scripts\activate
```

**Linux / macOS:**

```bash
python -m venv .venv
source .venv/bin/activate
```

### Install dependencies

```bash
pip install -r requirements.txt
```

### Configure environment

Copy `.env.example` to `.env` and configure the required development settings.

Never commit `.env` or expose approval/admin credentials.

### Start the application

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open:

**http://127.0.0.1:8000**

The application starts in deterministic simulation mode. No external API key is required for the default workflow.

### Run the test suite

```bash
pytest -v
```

The Round 1 implementation has previously passed:

```text
67 passed, 1 warning
```

Test results may vary with subsequent changes.

---

## 8. Railway Deployment

Custodian can be deployed using its Dockerfile and Railway configuration.

### Deployment Steps

1. Push the repository to GitHub.
2. Create a Railway project.
3. Deploy from the `custodian-agent` GitHub repository.
4. Allow Railway to build using the repository Dockerfile.
5. Configure the required environment variables.
6. Add a persistent volume mounted at `/data`.
7. Use a single application replica when using local SQLite and file locking.
8. Generate a public domain.
9. Verify the health endpoint.

### Environment Variables

Configure the following variables in Railway:

| Variable | Example |
|---|---|
| `MEMORY_PATH` | `/data/memory.json` |
| `NOTIFICATIONS_PATH` | `/data/notifications.json` |
| `STATE_DB_PATH` | `/data/custodian_state.db` |
| `APPROVAL_TIMEOUT_SEC` | `600` |
| `CUSTODIAN_APPROVER_KEY` | Secure deployment secret |
| `CUSTODIAN_ADMIN_KEY` | Secure deployment secret |

Optional LLM configuration:

| Variable | Purpose |
|---|---|
| `LLM_API_KEY` | Optional provider credential |
| `LLM_BASE_URL` | Optional API endpoint |
| `LLM_MODEL` | Optional model identifier |

Keep all credentials in Railway's environment-variable settings. Never place real credentials in source code or GitHub.

### Persistent Storage

Mount a Railway Persistent Volume at:

```text
/data
```

This allows configured local state files and the SQLite database to survive container replacement.

### Health Check

Verify:

```text
GET /health
```

Expected response:

```json
{
  "status": "ok"
}
```

### Deployment Isolation Note

Standard Railway containers do not provide privileged nested Docker sandboxing.

Round 1 therefore uses an allowlisted isolated subprocess verifier with:

- Fixed pre-written verification scripts.
- Temporary working directories.
- Restricted environment variables.
- A five-second execution timeout.

Full Daytona-based sandboxing is proposed for Round 2.

---

## 9. Demo Walkthrough

The following scenarios demonstrate the main Custodian workflow.

### Scenario 1 — Successful Incident Investigation and Remediation

1. Open the dashboard.
2. Leave all failure-drill checkboxes unchecked.
3. Click **Trigger Incident Alert**.
4. Observe the seven-step execution timeline.
5. Wait for the workflow to pause at `AWAITING_HUMAN_APPROVAL`.
6. Load the authorised operator challenge.
7. Review the proposed rollback and supporting evidence.
8. Approve the simulated remediation.
9. Verify the simulated deployment changes from `a9f3c2d` to `7b1e4f0`.
10. Inspect the four incident-report blocks.

### Scenario 2 — Logs-MCP Outage Recovery

1. Enable **Simulate Logs-MCP 503 Outage**.
2. Trigger an incident.
3. Observe two bounded retries.
4. Inspect the partial-evidence indicator.
5. Observe the reduced confidence level.
6. Verify simulated OpsNotify-MCP escalation.

### Scenario 3 — Verification Failure

1. Enable **Simulate Sandbox Verification Failure**.
2. Trigger an incident.
3. Observe the `SAFETY_ABORTED` transition.
4. Verify that the approval gate is not presented.
5. Confirm that no remediation is executed.

### Scenario 4 — Human Rejection and Memory Recall

1. Trigger a fresh incident.
2. Load the operator challenge.
3. Enter a rejection reason.
4. Select **REJECT & KEEP READ-ONLY**.
5. Verify that the simulated target remains unchanged (`writes=0`).
6. Inspect the escalation history and Synthetic Memory.
7. Trigger another incident.
8. Observe the Forensics Sub-Agent retrieving the previous rejection reason.

---

## 10. Safety and Threat Model

Safety is a core design requirement.

### Synthetic Execution

- No production infrastructure connections.
- No real GitHub API calls.
- No real cloud credentials.
- No real production remediation.
- No PII in synthetic Memory.

### Approval Enforcement

Remediation requires:

- The correct incident.
- The expected proposed action.
- The intended target service.
- A valid, single-use approval token.
- An unexpired approval challenge.
- Successful execution-time policy validation.

### Anti-Self-Approval

The initiator cannot approve their own incident.

Raw approval tokens are not returned by the investigation endpoint.

### Cross-Incident Protection

Global target execution locking and execution-time policy revalidation help prevent duplicate or no-op simulated rollbacks.

### Tool Allowlisting

ToolGuard restricts sub-agents to nine allowlisted tools and blocks disallowed host paths and shell/Python execution payloads.

### Synthetic Memory Protection

Memory uses a strict Pydantic allowlist with `extra="forbid"`.

Sensitive patterns such as emails, IP addresses, phone numbers, GitHub/AWS credentials, Bearer tokens, JWTs, and private keys are rejected or filtered.

These protections are defensive application-level controls, not a guarantee that every possible form of sensitive information will be detected.

---

## 11. Known Limitations

Custodian is a Round 1 prototype, not a production incident-response platform.

| Area | Current Limitation |
|---|---|
| Approval | Standalone development adapter, not hosted TrueForge Tool Approval or production IAM/OIDC |
| MCP | Simulated local interfaces, not live observability or GitHub integrations |
| Memory | Synthetic local storage, not managed TrueForge Memory |
| Sub-agents | Local Python orchestration, not managed hosted agents |
| Sandbox | Isolated subprocess, not OS-level container or Daytona isolation |
| Context Engineering | Token counts use `characters ÷ 4` estimates, not live tokenizer output |
| Runtime | Docker targets Python 3.12, but the local test run was performed on Windows Python 3.15.2; Python 3.12 runtime execution remains to be verified |

Production deployment would require additional authentication, authorisation, isolation, observability, persistence, and operational hardening.

---

## 12. Repository Structure

```text
custodian-agent/
│
├── app/
│   ├── main.py
│   ├── orchestrator.py
│   ├── approval_adapter.py
│   ├── memory_store.py
│   ├── state_machine.py
│   ├── state_store.py
│   ├── schemas.py
│   ├── simulated_mcp.py
│   ├── tool_guard.py
│   │
│   ├── mcp_tools/
│   │   └── opsnotify_mcp.py
│   │
│   ├── subagents/
│   │   ├── telemetry.py
│   │   ├── forensics.py
│   │   └── verifier.py
│   │
│   └── static/
│       └── index.html
│
├── skills/
│   ├── log-anomaly-extractor/
│   │   └── SKILL.md
│   ├── commit-blast-correlator/
│   │   └── SKILL.md
│   └── sandbox-rollback-verifier/
│       └── SKILL.md
│
├── synthetic_data/
│   └── scenario_checkout_5xx.py
│
├── tests/
│   ├── test_audit_fixes.py
│   ├── test_stage1.py
│   ├── test_stage2.py
│   └── test_stage3.py
│
├── docs/
│   ├── DEMO_VIDEO_SCRIPT.md
│   ├── frontend_backend_mapping.md
│   └── trueforge_integration.md
│
├── Dockerfile
├── railway.json
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## 13. Future Scope — Round 2

Potential extensions include:

- Genuine hosted TrueForge Tool Approval integration.
- Managed sub-agent orchestration.
- Live read-only observability integrations.
- GitHub and incident-management MCP servers.
- Daytona-based ephemeral sandbox execution.
- Production-grade identity and access management.
- Advanced incident correlation and historical learning.
- Real tokenizer-based context measurement.

These are proposed improvements, not claimed Round 1 capabilities.

---

## 14. Team

**Team Name:** helloworld

**Project:** Custodian — Autonomous Incident Triage and Human-Approved Remediation Agent

**Hackathon:** Code Relay 5.0, IIT Bhubaneswar

**Track:** Web2 — Agentic AI × TrueFoundry

**Sub-track:** 04 — Incident Response Agent

---

## 15. Links

- **GitHub Repository:** https://github.com/Aritradas159/custodian-agent
- **Live Demonstration:** https://custodian-agent-production.up.railway.app

---

### Final Note

Custodian demonstrates how autonomous agents can reduce the time and complexity involved in incident investigation without removing human oversight from critical remediation decisions.

**Diagnose with evidence. Remediate with approval.**
