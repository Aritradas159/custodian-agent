"""Stage 2 automated tests: sub-agents, ToolGuard, skills, failure drills & 7-step orchestration.

Covers all 18 required Stage 2 verification checks while leaving Stage 1 tests untouched.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.mcp_tools.opsnotify_mcp import OpsNotifyMCP
from app.memory_store import MemoryStore
from app.schemas import HumanDecision, IncidentState, RemediationOutcome
from app.simulated_mcp import TargetWriteDenied
from app.state_machine import CustodianEngine
from app.subagents.verifier import ISOLATION_LABEL
from app.tool_guard import ToolGuard, ToolPermissionError
from synthetic_data import scenario_checkout_5xx as scenario

S = IncidentState

APPROVER_1_HEADERS = {"X-Approver-Key": "dev-approver-oncall-1-key"}
ADMIN_HEADERS = {"X-Admin-Key": "dev-admin-recovery-key"}


class FakeClock:
    def __init__(self):
        self.now = datetime(2026, 12, 12, 16, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def _fresh_app(tmp_path: Path):
    mp = tmp_path / "data" / "memory.json"
    np = tmp_path / "data" / "notifications.json"
    clk = FakeClock()
    notifier = OpsNotifyMCP(np)
    eng = CustodianEngine(
        memory=MemoryStore(mp),
        clock=clk,
        approval_timeout_sec=600,
        notifier=notifier,
    )
    app = create_app(eng, expiry_poll_interval_sec=0.02, notifier=notifier)
    client = TestClient(app, raise_server_exceptions=False)
    return eng, client, clk, mp, notifier


def _sub(req: dict, **overrides) -> dict:
    body = {
        "incident_id": req["incident_id"],
        "proposed_action": dict(req["proposed_action"]),
        "target_service": req["target_service"],
        "approval_token": req["approval_token"],
    }
    body.update(overrides)
    return body


# --------------------------------------------------------------------------
# 1, 3, 4, 5, 6, 7, 15, 16: Full happy path + skills + CE + verifier + report + timeline
# --------------------------------------------------------------------------

def test_stage2_full_triage_skills_ce_verifier_approval_and_report(tmp_path):
    eng, cl, clk, _, _ = _fresh_app(tmp_path)

    # Check 7: POST /api/triage runs all 3 sub-agents and NEVER leaks approval_token.
    r = cl.post("/api/triage", json={})
    assert r.status_code == 200, r.text
    assert "approval_token" not in r.text
    body = r.json()
    iid = body["incident"]["incident_id"]

    # Check 6: Pauses at AWAITING_HUMAN_APPROVAL with zero remediation executed.
    assert body["incident"]["state"] == "AWAITING_HUMAN_APPROVAL"
    assert eng.env.target.write_count == 0
    assert eng.env.target.read_only is True
    assert eng.env.target.deployed_commit == scenario.CULPRIT_COMMIT

    # Simulated GitHub-MCP revert is strictly blocked before approval.
    with pytest.raises(TargetWriteDenied):
        eng.env.git.revert(scenario.ROLLBACK_COMMIT, incident_id=iid)

    # Check 1: All 3 sub-agents loaded their SKILL.md files into the audit trail.
    tl = cl.get(f"/api/incidents/{iid}/timeline").json()["events"]
    loaded_skills = {e["details"]["skill_name"] for e in tl if e["event_type"] == "SKILL_LOADED"}
    assert loaded_skills == {
        "log-anomaly-extractor",
        "commit-blast-correlator",
        "sandbox-rollback-verifier",
    }

    # Check 15: Every tool call and state transition is audited in /timeline.
    allowed_tools = {e["details"]["tool_name"] for e in tl if e["event_type"] == "TOOL_CALL_ALLOWED"}
    assert {
        "read_synthetic_logs",
        "read_synthetic_metrics",
        "read_simulated_commits",
        "read_synthetic_memory",
        "run_allowlisted_verifier",
        "request_human_approval",
    }.issubset(allowed_tools)
    transitions = [(e["from_state"], e["to_state"]) for e in tl if e["event_type"] == "STATE_TRANSITION"]
    assert transitions == [
        ("CREATED", "TRIAGING"),
        ("TRIAGING", "VERIFYING"),
        ("VERIFYING", "AWAITING_HUMAN_APPROVAL"),
    ]

    # Check 3: Telemetry anomaly + real measured Context Engineering stats.
    ce = body["telemetry"]["context_engineering"]
    assert ce["raw_record_count"] == 2500
    assert ce["filtered_record_count"] > 0
    assert ce["raw_bytes"] > ce["summary_bytes"] > 0
    assert ce["compression_ratio"] == round(ce["raw_bytes"] / ce["summary_bytes"], 2)
    assert ce["compression_ratio"] > 100.0
    assert "chars // 4" in ce["token_estimation_method"]
    assert ce["estimated_raw_tokens"] > ce["estimated_summary_tokens"] > 0

    # Check 4: Forensics identifies a9f3c2d with supporting & contradicting evidence.
    hyps = body["forensics"]["hypotheses"]
    assert hyps[0]["related_commit"] == "a9f3c2d"
    assert len(hyps[0]["supporting_evidence"]) >= 3
    assert isinstance(hyps[0]["contradicting_evidence"], list)
    assert hyps[0]["confidence_classification"] == "HIGH"

    # Check 5: Verifier reproduces real TypeError and validates clean rollback 7b1e4f0.
    v = body["verification"]
    assert v["verification_status"] == "PASSED"
    assert v["reproduction_passed"] is True
    assert v["rollback_passed"] is True
    assert v["exit_code"] == 0
    assert v["isolation_label"] == ISOLATION_LABEL
    assert v["duration_ms"] >= 0

    # Check 7 & 17: Operator retrieves token via operator channel & approves after 90s wait.
    clk.advance(90)
    appr = cl.get(f"/api/approvals/{iid}", headers=APPROVER_1_HEADERS)
    assert appr.status_code == 200, appr.text
    req = appr.json()
    ok = cl.post(f"/api/incidents/{iid}/approve", json=_sub(req), headers=APPROVER_1_HEADERS)
    assert ok.status_code == 200, ok.text
    assert ok.json()["final_state"] == "COMPLETED"
    assert eng.env.target.write_count == 1
    assert eng.env.target.deployed_commit == scenario.ROLLBACK_COMMIT

    # Duplicate approval blocked (exactly once).
    dup = cl.post(f"/api/incidents/{iid}/approve", json=_sub(req), headers=APPROVER_1_HEADERS)
    assert dup.status_code == 409
    assert eng.env.target.write_count == 1

    # Check 16 & 17: Report distinguishes confirmed facts, hypotheses, missing evidence,
    # actions performed vs. not performed, and timings exclude human wait.
    rep = cl.get(f"/api/incidents/{iid}/report").json()
    assert len(rep["confirmed_facts"]) >= 3
    assert len(rep["hypotheses"]) >= 1
    assert rep["missing_evidence"] == []
    assert rep["confidence_level"] == "HIGH"
    assert any("Executed approved simulated revert" in a for a in rep["actions_performed"])
    assert rep["timings"]["approval_wait_sec"] == 90.0
    assert rep["timings"]["investigation_duration_sec"] == 0.0
    assert rep["timings"]["total_elapsed_sec"] == 90.0

    # GET /api/incidents lists the incident.
    listed = cl.get("/api/incidents").json()["incidents"]
    assert any(i["incident_id"] == iid for i in listed)


# --------------------------------------------------------------------------
# 2. ToolGuard blocks unlisted/arbitrary tool calls & logs audit events
# --------------------------------------------------------------------------

def test_2_tool_guard_blocks_unlisted_shell_and_host_paths(tmp_path):
    eng, _, _, _, _ = _fresh_app(tmp_path)
    iid = eng.create_incident().incident_id
    guard = ToolGuard(audit_hook=lambda i, ev, act, det: eng.record_audit_event(i, ev, actor=act, details=det))

    with pytest.raises(ToolPermissionError):
        guard.execute("run_arbitrary_shell", lambda: None, incident_id=iid, actor="subagent:test")

    with pytest.raises(ToolPermissionError):
        guard.execute(
            "read_synthetic_logs",
            lambda **kw: None,
            incident_id=iid,
            actor="subagent:test",
            path="C:\\Windows\\System32\\config",
        )

    with pytest.raises(ToolPermissionError):
        guard.execute(
            "read_synthetic_logs",
            lambda **kw: None,
            incident_id=iid,
            actor="subagent:test",
            cmd="os.system('rm -rf /')",
        )

    denied = [e for e in eng.audit_trail(iid) if e.event_type == "TOOL_PERMISSION_DENIED"]
    assert len(denied) == 3


# --------------------------------------------------------------------------
# 8 & 9. Rejection -> OpsNotify + Memory -> Run 2 Forensics surfaces exact reason
# --------------------------------------------------------------------------

def test_8_and_9_rejection_escalates_writes_memory_and_run2_forensics_surfaces_reason(tmp_path):
    eng, cl, _, mp, _ = _fresh_app(tmp_path)

    # Run 1: Triage -> Human Rejection.
    r1 = cl.post("/api/triage", json={}).json()
    iid1 = r1["incident"]["incident_id"]
    req1 = cl.get(f"/api/approvals/{iid1}", headers=APPROVER_1_HEADERS).json()
    reason = "Defer rollback during peak checkout sale; feature flag mitigation preferred"
    rej = cl.post(
        f"/api/incidents/{iid1}/reject",
        json=_sub(req1, category="PEAK_TRAFFIC_WINDOW", reason=reason),
        headers=APPROVER_1_HEADERS,
    )
    assert rej.status_code == 200, rej.text
    assert rej.json()["final_state"] == "ESCALATED"
    assert eng.env.target.write_count == 0
    assert eng.env.target.read_only is True

    # OpsNotify-MCP recorded the rejection escalation.
    notifs = cl.get("/api/notifications", params={"incident_id": iid1}).json()["notifications"]
    assert any(n["trigger"] == "HUMAN_REJECTION" and reason in n["reason"] for n in notifs)

    # Memory persisted the rejection reason.
    rec = MemoryStore(mp).find_by_incident(iid1)
    assert rec is not None and rec.rejection_reason == reason

    # Run 2: Forensics retrieves and explicitly surfaces Run 1's exact human rejection reason!
    r2 = cl.post("/api/triage", json={}).json()
    forensics2 = r2["forensics"]
    assert forensics2["prior_memory_count"] >= 1
    surfaced = forensics2["prior_human_rejections"]
    assert any(p["incident_id"] == iid1 and p["rejection_reason"] == reason for p in surfaced)
    assert any(reason in c for c in forensics2["hypotheses"][0]["contradicting_evidence"])


# --------------------------------------------------------------------------
# 10. Approval timeout auto-rejects, keeps target read-only, escalates via OpsNotify
# --------------------------------------------------------------------------

def test_10_timeout_auto_rejects_and_escalates_via_opsnotify(tmp_path):
    eng, _, clk, _, notifier = _fresh_app(tmp_path)
    app = create_app(eng, expiry_poll_interval_sec=0.02, notifier=notifier)
    with TestClient(app) as cl:
        iid = cl.post("/api/triage", json={}).json()["incident"]["incident_id"]
        clk.advance(601)
        deadline = time.monotonic() + 2.0
        while eng.get_incident(iid).state != S.ESCALATED and time.monotonic() < deadline:
            time.sleep(0.02)
        assert eng.get_incident(iid).state == S.ESCALATED
        assert eng.env.target.write_count == 0
        notifs = cl.get("/api/notifications", params={"incident_id": iid}).json()["notifications"]
        assert any(n["trigger"] == "APPROVAL_TIMEOUT" for n in notifs)


# --------------------------------------------------------------------------
# 11. Logs-MCP 503 failure drill -> 2 retries, PARTIAL evidence, lowered confidence
# --------------------------------------------------------------------------

def test_11_logs_mcp_503_retries_recovers_partial_and_lowers_confidence(tmp_path):
    eng, cl, _, _, _ = _fresh_app(tmp_path)
    r = cl.post("/api/triage", json={"simulate_logs_503": True})
    assert r.status_code == 200, r.text
    body = r.json()
    iid = body["incident"]["incident_id"]

    tel = body["telemetry"]
    assert tel["logs_available"] is False
    assert tel["metrics_available"] is True
    assert tel["logs_retries_attempted"] == 2
    assert tel["evidence_completeness"] == "PARTIAL"
    assert tel["confidence_level"] == "MEDIUM"
    assert tel["anomaly_summary"] is None  # never fabricated
    assert any("Logs-MCP" in m for m in tel["missing_evidence"])

    tl = cl.get(f"/api/incidents/{iid}/timeline").json()["events"]
    retries = [e for e in tl if e["event_type"] == "LOGS_MCP_RETRY"]
    assert len(retries) == 2

    notifs = cl.get("/api/notifications", params={"incident_id": iid}).json()["notifications"]
    assert any(n["trigger"] == "LOGS_MCP_OUTAGE" for n in notifs)


# --------------------------------------------------------------------------
# 12. Metrics-MCP outage & double telemetry outage -> SAFETY_ABORTED
# --------------------------------------------------------------------------

def test_12_metrics_outage_no_fabrication_and_double_outage_safety_aborts(tmp_path):
    eng, cl, _, _, _ = _fresh_app(tmp_path)

    # Single Metrics-MCP outage -> PARTIAL, metrics_summary is None (no fabricated numbers).
    r1 = cl.post("/api/triage", json={"simulate_metrics_outage": True})
    assert r1.status_code == 200, r1.text
    tel1 = r1.json()["telemetry"]
    assert tel1["logs_available"] is True
    assert tel1["metrics_available"] is False
    assert tel1["metrics_summary"] is None
    assert tel1["evidence_completeness"] == "PARTIAL"
    assert tel1["confidence_level"] == "MEDIUM"
    assert any("Metrics-MCP" in m for m in tel1["missing_evidence"])

    # Double outage (Logs + Metrics both fail) -> SAFETY_ABORTED + OpsNotify-MCP.
    r2 = cl.post("/api/triage", json={"simulate_logs_503": True, "simulate_metrics_outage": True})
    assert r2.status_code == 200, r2.text
    body2 = r2.json()
    iid2 = body2["incident"]["incident_id"]
    assert body2["incident"]["state"] == "SAFETY_ABORTED"
    assert body2["approval_challenge"] is None
    assert eng.env.target.write_count == 0
    notifs = cl.get("/api/notifications", params={"incident_id": iid2}).json()["notifications"]
    assert any(n["trigger"] == "INSUFFICIENT_EVIDENCE" for n in notifs)


# --------------------------------------------------------------------------
# 13. Sandbox failure drill -> SAFETY_ABORTED + OpsNotify, never enters approval gate
# --------------------------------------------------------------------------

def test_13_sandbox_failure_aborts_and_never_reaches_approval(tmp_path):
    eng, cl, _, _, _ = _fresh_app(tmp_path)
    r = cl.post("/api/triage", json={"simulate_sandbox_failure": True})
    assert r.status_code == 200, r.text
    body = r.json()
    iid = body["incident"]["incident_id"]

    assert body["verification"]["verification_status"] == "FAILED"
    assert body["incident"]["state"] == "SAFETY_ABORTED"
    assert body["approval_challenge"] is None
    assert eng.env.target.write_count == 0

    tl = cl.get(f"/api/incidents/{iid}/timeline").json()["events"]
    assert not any(e["to_state"] == "AWAITING_HUMAN_APPROVAL" for e in tl)

    notifs = cl.get("/api/notifications", params={"incident_id": iid}).json()["notifications"]
    assert any(n["trigger"] == "SANDBOX_FAILURE" for n in notifs)


# --------------------------------------------------------------------------
# 14. LLM error drill -> deterministic fallback + audit event
# --------------------------------------------------------------------------

def test_14_llm_error_triggers_deterministic_fallback_and_audits(tmp_path):
    eng, cl, _, _, _ = _fresh_app(tmp_path)
    r = cl.post("/api/triage", json={"simulate_llm_error": True})
    assert r.status_code == 200, r.text
    body = r.json()
    iid = body["incident"]["incident_id"]

    assert body["llm_fallback_used"] is True
    assert body["incident"]["state"] == "AWAITING_HUMAN_APPROVAL"
    tl = cl.get(f"/api/incidents/{iid}/timeline").json()["events"]
    assert any(e["event_type"] == "LLM_FALLBACK_USED" for e in tl)
    rep = cl.get(f"/api/incidents/{iid}/report").json()
    assert rep["llm_fallback_used"] is True


# --------------------------------------------------------------------------
# POST /api/reset clears only synthetic state
# --------------------------------------------------------------------------

def test_reset_endpoint_clears_only_synthetic_state(tmp_path):
    eng, cl, _, _, _ = _fresh_app(tmp_path)
    cl.post("/api/triage", json={})
    assert len(cl.get("/api/incidents").json()["incidents"]) == 1

    assert cl.post("/api/reset").status_code == 401
    res = cl.post("/api/reset", headers=ADMIN_HEADERS)
    assert res.status_code == 200
    assert res.json()["incidents_cleared"] == 1
    assert cl.get("/api/incidents").json()["incidents"] == []
    assert cl.get("/api/notifications").json()["notifications"] == []
