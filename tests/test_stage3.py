"""Stage 3 end-to-end, UI, deployment-config, and restart-persistence tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.approval_adapter import ActorRole, AuthenticatedActor
from app.main import create_app
from app.mcp_tools.opsnotify_mcp import OpsNotifyMCP
from app.memory_store import MemoryStore
from app.orchestrator import CustodianOrchestrator, TriageRequest
from app.schemas import ApprovalSubmission, IncidentState
from app.state_machine import ApprovalConflict, CustodianEngine
from synthetic_data import scenario_checkout_5xx as scenario

ROOT = Path(__file__).resolve().parent.parent
APPROVER_1_HEADERS = {"X-Approver-Key": "dev-approver-oncall-1-key"}
APPROVER_1 = AuthenticatedActor(actor_id="synthetic-oncall-1", role=ActorRole.APPROVER)


class FakeClock:
    def __init__(self):
        self.now = datetime(2026, 12, 12, 18, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def _fresh_client(tmp_path: Path):
    mp = tmp_path / "data" / "memory.json"
    np = tmp_path / "data" / "notifications.json"
    db = tmp_path / "data" / "custodian_state.db"
    clk = FakeClock()
    notifier = OpsNotifyMCP(np)
    eng = CustodianEngine(
        memory=MemoryStore(mp),
        clock=clk,
        approval_timeout_sec=600,
        notifier=notifier,
        state_db_path=db,
    )
    app = create_app(eng, expiry_poll_interval_sec=0.05, notifier=notifier)
    return eng, TestClient(app, raise_server_exceptions=False), clk, db, mp, np


# --------------------------------------------------------------------------
# Test A — Frontend (GET /)
# --------------------------------------------------------------------------

def test_a_frontend_served_with_required_sections_and_no_hardcoded_keys(tmp_path):
    _, cl, _, _, _, _ = _fresh_client(tmp_path)
    r = cl.get("/")
    assert r.status_code == 200
    html = r.text
    assert "CUSTODIAN" in html
    assert "Diagnose with evidence. Remediate with approval." in html
    assert (
        "SIMULATION MODE — All incidents, telemetry, repositories, and remediation actions are synthetic. "
        "No production infrastructure is connected."
    ) in html
    assert "Trigger Incident Alert" in html
    assert "HUMAN APPROVAL REQUIRED" in html
    assert "APPROVE REVERT" in html
    assert "REJECT &amp; KEEP READ-ONLY" in html
    assert "Incident Report" in html
    assert "Synthetic Memory" in html
    assert "TrueForge-Compatible Approval Adapter (Round 1 Standalone)" in html
    assert "Simulated MCP Interfaces" in html
    assert "Allowlisted Isolated Subprocess Verifier — Railway-safe; Daytona proposed for Round 2" in html
    # Never hardcode standalone dev credentials in frontend JS.
    assert "dev-approver-oncall-1-key" not in html
    assert "dev-admin-recovery-key" not in html


# --------------------------------------------------------------------------
# Test B — Health (GET /health)
# --------------------------------------------------------------------------

def test_b_health_endpoint(tmp_path):
    _, cl, _, _, _, _ = _fresh_client(tmp_path)
    r = cl.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["approval_adapter"] == "TrueForge-Compatible Approval Adapter (Round 1 Standalone)"
    assert body["interfaces"] == "Simulated MCP Interfaces"


# --------------------------------------------------------------------------
# Test C — End-to-end happy path (UI-equivalent HTTP workflow)
# --------------------------------------------------------------------------

def test_c_e2e_happy_path_via_api(tmp_path):
    eng, cl, clk, _, _, _ = _fresh_client(tmp_path)

    # 1. Trigger /api/triage
    t = cl.post("/api/triage", json={})
    assert t.status_code == 200, t.text
    assert "approval_token" not in t.text
    iid = t.json()["incident"]["incident_id"]

    # 2 & 3. Retrieve incident state
    inc = cl.get(f"/api/incidents/{iid}")
    assert inc.status_code == 200
    assert inc.json()["state"] == "AWAITING_HUMAN_APPROVAL"

    # 4 & 5. Authenticate as authorized approver and retrieve pending approval
    assert cl.get(f"/api/approvals/{iid}").status_code == 401
    appr = cl.get(f"/api/approvals/{iid}", headers=APPROVER_1_HEADERS)
    assert appr.status_code == 200, appr.text
    req = appr.json()

    # 6. Approve using actual backend schema
    clk.advance(15)
    ok = cl.post(
        f"/api/incidents/{iid}/approve",
        headers=APPROVER_1_HEADERS,
        json={
            "incident_id": req["incident_id"],
            "proposed_action": req["proposed_action"],
            "target_service": req["target_service"],
            "approval_token": req["approval_token"],
        },
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["final_state"] == "COMPLETED"

    # 7. Retrieve final incident report
    rep = cl.get(f"/api/incidents/{iid}/report").json()
    assert rep["final_state"] == "COMPLETED"
    assert rep["remediation_outcome"] == "SUCCEEDED"
    assert rep["timings"]["approval_wait_sec"] == 15.0

    # 8. Retrieve Memory
    mem = cl.get("/api/memory").json()["entries"]
    assert any(e["incident_id"] == iid and e["remediation_outcome"] == "SUCCEEDED" for e in mem)

    # 9. Verify remediation executed exactly once
    target = cl.get("/api/target").json()
    assert target["write_count"] == 1
    assert target["deployed_commit"] == scenario.ROLLBACK_COMMIT
    assert target["read_only"] is True
    assert eng.remediation_count(iid) == 1


# --------------------------------------------------------------------------
# Test D — Rejection
# --------------------------------------------------------------------------

def test_d_e2e_rejection_keeps_target_unchanged_and_records_memory(tmp_path):
    _, cl, _, _, _, _ = _fresh_client(tmp_path)
    iid = cl.post("/api/triage", json={}).json()["incident"]["incident_id"]
    req = cl.get(f"/api/approvals/{iid}", headers=APPROVER_1_HEADERS).json()

    reason = "Hold rollback until traffic subsides"
    r = cl.post(
        f"/api/incidents/{iid}/reject",
        headers=APPROVER_1_HEADERS,
        json={
            "incident_id": req["incident_id"],
            "proposed_action": req["proposed_action"],
            "target_service": req["target_service"],
            "approval_token": req["approval_token"],
            "category": "PEAK_TRAFFIC_WINDOW",
            "reason": reason,
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["final_state"] == "ESCALATED"

    target = cl.get("/api/target").json()
    assert target["write_count"] == 0
    assert target["deployed_commit"] == scenario.CULPRIT_COMMIT
    assert target["read_only"] is True

    mem = cl.get("/api/memory").json()["entries"]
    assert any(e["incident_id"] == iid and e["rejection_reason"] == reason for e in mem)


# --------------------------------------------------------------------------
# Test E — All four failure drills via actual API
# --------------------------------------------------------------------------

def test_e_all_four_failure_drills_via_api(tmp_path):
    _, cl, _, _, _, _ = _fresh_client(tmp_path)

    r1 = cl.post("/api/triage", json={"simulate_logs_503": True})
    assert r1.status_code == 200
    assert r1.json()["telemetry"]["evidence_completeness"] == "PARTIAL"
    assert r1.json()["telemetry"]["logs_retries_attempted"] == 2

    r2 = cl.post("/api/triage", json={"simulate_metrics_outage": True})
    assert r2.status_code == 200
    assert r2.json()["telemetry"]["metrics_summary"] is None
    assert r2.json()["telemetry"]["evidence_completeness"] == "PARTIAL"

    r3 = cl.post("/api/triage", json={"simulate_sandbox_failure": True})
    assert r3.status_code == 200
    assert r3.json()["incident"]["state"] == "SAFETY_ABORTED"
    assert r3.json()["approval_challenge"] is None

    r4 = cl.post("/api/triage", json={"simulate_llm_error": True})
    assert r4.status_code == 200
    assert r4.json()["llm_fallback_used"] is True


# --------------------------------------------------------------------------
# Test F — Deployment configuration (Dockerfile, railway.json, .dockerignore)
# --------------------------------------------------------------------------

def test_f_deployment_configuration_files():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in dockerfile
    assert "0.0.0.0" in dockerfile
    assert "${PORT:-8000}" in dockerfile
    assert "--reload" not in dockerfile
    assert "/data" in dockerfile

    railway = json.loads((ROOT / "railway.json").read_text(encoding="utf-8"))
    assert railway["build"]["builder"] == "DOCKERFILE"
    assert railway["deploy"]["healthcheckPath"] == "/health"
    assert "${PORT:-8000}" in railway["deploy"]["startCommand"]

    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    for entry in (".venv", ".git", ".env", "__pycache__", ".pytest_cache", "data/"):
        assert entry in dockerignore


# --------------------------------------------------------------------------
# Test G — SQLite Persistence across process restarts
# --------------------------------------------------------------------------

def test_g_sqlite_persistence_survives_restart_and_prevents_duplicate_remediation(tmp_path):
    mp = tmp_path / "data" / "memory.json"
    np = tmp_path / "data" / "notifications.json"
    db = tmp_path / "data" / "custodian_state.db"
    clk = FakeClock()

    # Process 1: Triage pauses at AWAITING_HUMAN_APPROVAL.
    eng1 = CustodianEngine(memory=MemoryStore(mp), clock=clk, notifier=OpsNotifyMCP(np), state_db_path=db)
    orch1 = CustodianOrchestrator(eng1)
    res1 = orch1.run_triage(TriageRequest())
    iid = res1.incident.incident_id
    assert res1.incident.state == IncidentState.AWAITING_HUMAN_APPROVAL
    audit_count_before = len(eng1.audit_trail(iid))

    # Process 2 ("restart"): Fresh CustodianEngine loads incident, pending approval, and audit trail from SQLite.
    eng2 = CustodianEngine(memory=MemoryStore(mp), clock=clk, notifier=OpsNotifyMCP(np), state_db_path=db)
    assert eng2.get_incident(iid).state == IncidentState.AWAITING_HUMAN_APPROVAL
    assert len(eng2.audit_trail(iid)) == audit_count_before

    req = eng2.get_pending_approval(iid, APPROVER_1)
    sub = ApprovalSubmission(
        incident_id=iid,
        proposed_action=req.proposed_action,
        target_service=req.target_service,
        approval_token=req.approval_token,
    )
    rep = eng2.approve(iid, sub, APPROVER_1)
    assert rep.final_state == IncidentState.COMPLETED
    assert eng2.env.target.write_count == 1

    # Process 3 (second "restart"): Target state & completed status persist; replay is blocked (no duplicate remediation).
    eng3 = CustodianEngine(memory=MemoryStore(mp), clock=clk, notifier=OpsNotifyMCP(np), state_db_path=db)
    assert eng3.get_incident(iid).state == IncidentState.COMPLETED
    assert eng3.env.target.deployed_commit == scenario.ROLLBACK_COMMIT
    assert eng3.env.target.write_count == 1
    try:
        eng3.approve(iid, sub, APPROVER_1)
        assert False, "expected ApprovalConflict on replay after restart"
    except ApprovalConflict:
        pass
    assert eng3.env.target.write_count == 1
