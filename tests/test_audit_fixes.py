"""Regression tests for every Stage 1 audit finding.

Proves:
  1. Approval identity boundary & anti-self-approval (API + direct engine).
  2. Cross-incident duplicate remediation blocked by atomic execution policy & lock.
  3. Mutation-sensitive lock test (fails if execution lock is removed).
  4. Strict Memory allowlisting & all 11 sensitive audit samples + private keys/headers.
  5. Rejection reason validation (email, newline, raw log) & UTC/naive clock handling.
  6. Persistence failure safety (cannot leave unhandled 500 or un-audited rollback).
  7. Per-approver rate limiting, temporary lockout, admin recovery, no self-unlock.
  8. Deterministic background expiry service (no polling needed) + startup reconciliation.
  9. Recoverable corrupted Memory (partial salvage, full corruption, BOM foreign JSON,
     reset backup, orphaned lock recovery, concurrent writes).
 10. Consistent API error handling (400/409, no 422 on approval, no stack/path leaks).
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.approval_adapter import (
    ActorRole,
    ApprovalAuthError,
    AuthenticatedActor,
    SelfApprovalForbiddenError,
)
from app.main import create_app
from app.memory_store import MemoryStore, UnsafeResetError
from app.schemas import (
    APPROVAL_ADAPTER_LABEL,
    ApprovalSubmission,
    HumanDecision,
    IncidentState,
    MemoryRecord,
    RejectionCategory,
    RemediationOutcome,
)
from app.simulated_mcp import SimulatedDeploymentTarget, SimulatedEnvironment
from app.state_machine import ApprovalConflict, ApprovalExpiryService, CustodianEngine
from synthetic_data import scenario_checkout_5xx as scenario

S = IncidentState

INITIATOR_HEADERS = {"X-Initiator-Key": "dev-initiator-agent-key"}
APPROVER_1_HEADERS = {"X-Approver-Key": "dev-approver-oncall-1-key"}
APPROVER_2_HEADERS = {"X-Approver-Key": "dev-approver-oncall-2-key"}
ADMIN_HEADERS = {"X-Admin-Key": "dev-admin-recovery-key"}

APPROVER_1 = AuthenticatedActor(actor_id="synthetic-oncall-1", role=ActorRole.APPROVER)
APPROVER_2 = AuthenticatedActor(actor_id="synthetic-oncall-2", role=ActorRole.APPROVER)
ADMIN_1 = AuthenticatedActor(actor_id="synthetic-admin-1", role=ActorRole.ADMIN)


class FakeClock:
    def __init__(self, tz=timezone.utc):
        self.now = datetime(2026, 12, 12, 14, 0, 0, tzinfo=tz)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def _fresh(tmp_path: Path, tz=timezone.utc, lockout_sec: int = 120, env=None):
    mp = tmp_path / "data" / "memory.json"
    clk = FakeClock(tz)
    eng = CustodianEngine(
        memory=MemoryStore(mp),
        env=env,
        clock=clk,
        approval_timeout_sec=600,
        lockout_duration_sec=lockout_sec,
    )
    app = create_app(eng, expiry_poll_interval_sec=0.02)
    return eng, TestClient(app, raise_server_exceptions=False), clk, mp


def _open(client: TestClient, approver_headers=APPROVER_1_HEADERS, initiator_headers=None):
    inc = client.post("/api/incidents", json={}, headers=initiator_headers or {}).json()
    iid = inc["incident_id"]
    inv = client.post(f"/api/incidents/{iid}/investigate")
    assert inv.status_code == 200, inv.text
    assert "approval_token" not in inv.text
    req = client.get(f"/api/approvals/pending/{iid}", headers=approver_headers)
    assert req.status_code == 200, req.text
    return iid, req.json()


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
# 1. Prevent self-approval & enforce approval identity boundary
# --------------------------------------------------------------------------

def test_1_investigate_never_exposes_token_and_blocks_unauthenticated_approval(tmp_path):
    eng, cl, _, _ = _fresh(tmp_path)
    iid = cl.post("/api/incidents", json={}).json()["incident_id"]
    inv = cl.post(f"/api/incidents/{iid}/investigate")
    assert inv.status_code == 200
    body = inv.json()
    assert "approval_token" not in inv.text
    assert body["approval_challenge"]["adapter"] == APPROVAL_ADAPTER_LABEL
    assert "Not genuine TrueForge Tool Approval" in body["approval_challenge"]["adapter_notice"]

    # Unauthenticated caller cannot fetch pending token or approve.
    assert cl.get(f"/api/approvals/pending/{iid}").status_code == 401
    assert cl.get("/api/approvals/pending").status_code == 401
    fake_sub = {
        "incident_id": iid,
        "proposed_action": body["approval_challenge"]["proposed_action"],
        "target_service": "checkout-api",
        "approval_token": "anything",
    }
    assert cl.post(f"/api/incidents/{iid}/approve", json=fake_sub).status_code == 401
    assert eng.env.target.write_count == 0


def test_1_initiator_cannot_self_approve_via_api_or_direct_call(tmp_path):
    eng, cl, _, _ = _fresh(tmp_path)
    # Case A: default agent initiator key cannot fetch token or approve.
    iid = cl.post("/api/incidents", json={}, headers=INITIATOR_HEADERS).json()["incident_id"]
    cl.post(f"/api/incidents/{iid}/investigate")
    r = cl.get(f"/api/approvals/pending/{iid}", headers=INITIATOR_HEADERS)
    assert r.status_code == 403
    assert r.json()["error"] == "self_approval_forbidden"

    # Case B: if human-oncall-1 initiates an incident, human-oncall-1 CANNOT approve it,
    # while human-oncall-2 CAN.
    iid2 = cl.post("/api/incidents", json={}, headers=APPROVER_1_HEADERS).json()["incident_id"]
    cl.post(f"/api/incidents/{iid2}/investigate")
    r_self = cl.get(f"/api/approvals/pending/{iid2}", headers=APPROVER_1_HEADERS)
    assert r_self.status_code == 403
    assert r_self.json()["error"] == "self_approval_forbidden"

    # human-oncall-2 fetches token; even if human-oncall-1 obtains the token,
    # self-approval is still blocked at approve()!
    req2 = cl.get(f"/api/approvals/pending/{iid2}", headers=APPROVER_2_HEADERS).json()
    r_self_approve = cl.post(f"/api/incidents/{iid2}/approve", json=_sub(req2), headers=APPROVER_1_HEADERS)
    assert r_self_approve.status_code == 403
    assert r_self_approve.json()["error"] == "self_approval_forbidden"
    assert eng.env.target.write_count == 0

    # Direct engine call by initiator also raises SelfApprovalForbiddenError.
    with pytest.raises(SelfApprovalForbiddenError):
        eng.approve(
            iid2,
            ApprovalSubmission(**_sub(req2)),
            APPROVER_1,
        )
    # Direct engine call without AuthenticatedActor raises ApprovalAuthError.
    with pytest.raises(ApprovalAuthError):
        eng.approve(iid2, ApprovalSubmission(**_sub(req2)), None)  # type: ignore[arg-type]

    # human-oncall-2 (distinct from initiator) succeeds and full label is audited.
    ok = cl.post(f"/api/incidents/{iid2}/approve", json=_sub(req2), headers=APPROVER_2_HEADERS)
    assert ok.status_code == 200
    approved_events = [e for e in ok.json()["audit_trail"] if e["event_type"] == "HUMAN_APPROVED"]
    assert approved_events[0]["details"]["adapter"] == APPROVAL_ADAPTER_LABEL


# --------------------------------------------------------------------------
# 2. Prevent cross-incident duplicate remediation & mutation-sensitive lock test
# --------------------------------------------------------------------------

def test_2_cross_incident_duplicate_remediation_blocked(tmp_path):
    eng, cl, _, _ = _fresh(tmp_path)
    iid_a, req_a = _open(cl)
    iid_b, req_b = _open(cl)

    ra = cl.post(f"/api/incidents/{iid_a}/approve", json=_sub(req_a), headers=APPROVER_1_HEADERS)
    assert ra.status_code == 200
    assert ra.json()["final_state"] == "COMPLETED"
    assert eng.env.target.write_count == 1
    assert eng.env.target.deployed_commit == scenario.ROLLBACK_COMMIT

    # Second independently approved incident MUST be rejected (409), NOT run a no-op!
    rb = cl.post(f"/api/incidents/{iid_b}/approve", json=_sub(req_b), headers=APPROVER_2_HEADERS)
    assert rb.status_code == 409
    assert rb.json()["error"] == "approval_conflict"
    assert eng.env.target.write_count == 1
    assert eng.get_incident(iid_b).state == S.SAFETY_ABORTED
    assert eng.report(iid_b).remediation_outcome == RemediationOutcome.NOT_EXECUTED
    assert any(e.event_type == "EXECUTION_POLICY_REJECTED" for e in eng.audit_trail(iid_b))


class _OverlapDetectingTarget(SimulatedDeploymentTarget):
    """Test target that forces a thread yield inside rollback() and flags concurrent entry.

    If CustodianEngine's execution lock is removed (mutation M02), two threads
    calling approve() concurrently will overlap inside rollback() or both pass
    the pre-check before the first commits, causing this test to FAIL.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.active_in_rollback = 0
        self.max_concurrent = 0
        self._probe_lock = threading.Lock()

    def rollback(self, to_commit: str, incident_id: str, expected_from_commit: str | None = None):
        with self._probe_lock:
            self.active_in_rollback += 1
            self.max_concurrent = max(self.max_concurrent, self.active_in_rollback)
        try:
            time.sleep(0.03)  # widens race window so lock removal deterministically fails
            return super().rollback(to_commit, incident_id, expected_from_commit=expected_from_commit)
        finally:
            with self._probe_lock:
                self.active_in_rollback -= 1


def test_2_simultaneous_cross_incident_execution_proves_lock_and_policy(tmp_path):
    env = SimulatedEnvironment()
    env.target = _OverlapDetectingTarget(
        service_id=env.bundle["service_id"],
        deployed_commit=env.bundle["git"]["deployed_commit"],
        known_commits=[c["sha"] for c in env.bundle["git"]["commits"]],
    )
    eng, _, _, _ = _fresh(tmp_path, env=env)
    iids_reqs = []
    for _ in range(4):
        iid = eng.create_incident().incident_id
        eng.investigate(iid)
        req = eng.get_pending_approval(iid, APPROVER_1)
        iids_reqs.append((iid, req))

    barrier = threading.Barrier(4)
    outcomes: list[str] = []

    def worker(iid, req):
        barrier.wait()
        try:
            eng.approve(
                iid,
                ApprovalSubmission(
                    incident_id=iid,
                    proposed_action=req.proposed_action,
                    target_service=req.target_service,
                    approval_token=req.approval_token,
                ),
                APPROVER_1,
            )
            outcomes.append("ok")
        except ApprovalConflict:
            outcomes.append("conflict")
        except Exception as exc:  # noqa: BLE001
            outcomes.append(f"err:{type(exc).__name__}")

    threads = [threading.Thread(target=worker, args=pair) for pair in iids_reqs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert outcomes.count("ok") == 1, outcomes
    assert outcomes.count("conflict") == 3, outcomes
    assert env.target.write_count == 1
    assert env.target.max_concurrent == 1


# --------------------------------------------------------------------------
# 3. Strict Memory validation (all 11 audit samples + private keys/headers)
# --------------------------------------------------------------------------

SENSITIVE_AUDIT_SAMPLES = {
    "bearer_no_colon": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc",
    "github_pat": "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
    "aws_key": "AKIAIOSFODNN7EXAMPLE",
    "person_name": "Ask Priya Sharma (HR) to confirm",
    "intl_phone": "+91 98765 43210",
    "ipv6": "2001:db8::1",
    "plain_password": "password is hunter2",
    "raw_text_log_line": "2026-01-15T09:31:00Z ERROR checkout-api POST /api/v1/orders 500 TypeError",
    "email": "a@b.com",
    "ipv4": "10.1.2.3",
    "password_colon": "password: x",
    "auth_header": "Authorization: Token abcdef123456",
    "private_key": "-----BEGIN RSA PRIVATE KEY-----",
    "embedded_json": 'see {"level":"ERROR"} output',
}


@pytest.mark.parametrize("name,sample", list(SENSITIVE_AUDIT_SAMPLES.items()))
def test_3_memory_rejects_all_sensitive_samples(name, sample):
    with pytest.raises(ValidationError):
        MemoryRecord(
            incident_id="INC-test0001",
            incident_signature="sig-0123456789abcdef",
            service_id="checkout-api",
            hypothesis="Commit a9f3c2d broke apply_discount",
            verification_status="VERIFIED",
            human_decision="REJECTED",
            rejection_category=RejectionCategory.OTHER,
            rejection_reason=sample,
            remediation_outcome="NOT_EXECUTED",
            timestamp_utc=datetime(2026, 12, 12, 14, 0, tzinfo=timezone.utc),
        )


# --------------------------------------------------------------------------
# 4. Rejection reason validation, newlines, non-UTC & naive clocks, persistence safety
# --------------------------------------------------------------------------

def test_4_rejection_with_email_returns_400_without_mutating_state(tmp_path):
    eng, cl, _, mp = _fresh(tmp_path)
    iid, req = _open(cl)

    r = cl.post(
        f"/api/incidents/{iid}/reject",
        json=_sub(req, reason="Rejected per ticket, ask alice@example.com"),
        headers=APPROVER_1_HEADERS,
    )
    assert r.status_code == 400
    assert r.json()["error"] == "approval_invalid"
    # Incident stays AWAITING_HUMAN_APPROVAL and token is NOT burned!
    assert eng.get_incident(iid).state == S.AWAITING_HUMAN_APPROVAL
    assert not mp.exists()

    # Approver can resubmit a sanitized reason cleanly.
    r2 = cl.post(
        f"/api/incidents/{iid}/reject",
        json=_sub(req, category="PEAK_TRAFFIC_WINDOW", reason="Deferred during peak checkout traffic"),
        headers=APPROVER_1_HEADERS,
    )
    assert r2.status_code == 200
    rec = MemoryStore(mp).find_by_incident(iid)
    assert rec is not None
    assert rec.rejection_category == RejectionCategory.PEAK_TRAFFIC_WINDOW
    assert rec.rejection_reason == "Deferred during peak checkout traffic"


def test_4_rejection_with_newlines_safely_normalized_and_persisted(tmp_path):
    eng, cl, _, mp = _fresh(tmp_path)
    iid, req = _open(cl)

    r = cl.post(
        f"/api/incidents/{iid}/reject",
        json=_sub(req, category="PREFER_ALTERNATIVE_FIX", reason="line one\nline two\r\nline three"),
        headers=APPROVER_1_HEADERS,
    )
    assert r.status_code == 200, r.text
    assert eng.get_incident(iid).state == S.ESCALATED
    rec = MemoryStore(mp).find_by_incident(iid)
    assert rec is not None
    assert rec.rejection_reason == "line one line two line three"


def test_4_non_utc_clock_normalized_to_utc_and_naive_clock_rejected(tmp_path):
    ist = timezone(timedelta(hours=5, minutes=30))
    eng, cl, _, mp = _fresh(tmp_path, tz=ist)
    iid, req = _open(cl)
    r = cl.post(f"/api/incidents/{iid}/approve", json=_sub(req), headers=APPROVER_1_HEADERS)
    assert r.status_code == 200, r.text
    assert eng.get_incident(iid).created_at.utcoffset() == timedelta(0)
    rec = MemoryStore(mp).find_by_incident(iid)
    assert rec is not None
    assert rec.timestamp_utc.utcoffset() == timedelta(0)

    # Naive clock is explicitly rejected.
    naive_eng = CustodianEngine(
        memory=MemoryStore(tmp_path / "naive" / "memory.json"),
        clock=lambda: datetime(2026, 12, 12, 14, 0, 0),
    )
    with pytest.raises(ValueError, match="naive"):
        naive_eng.create_incident()


def test_4_persistence_failure_does_not_crash_approve_and_audits_failure(tmp_path, monkeypatch):
    eng, cl, _, _ = _fresh(tmp_path)
    iid, req = _open(cl)

    def boom(_record):
        raise OSError("simulated disk full")

    monkeypatch.setattr(eng.memory, "add", boom)
    r = cl.post(f"/api/incidents/{iid}/approve", json=_sub(req), headers=APPROVER_1_HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["final_state"] == "COMPLETED"
    assert eng.env.target.deployed_commit == scenario.ROLLBACK_COMMIT
    assert any(e["event_type"] == "MEMORY_WRITE_FAILED" for e in body["audit_trail"])


# --------------------------------------------------------------------------
# 5. Per-approver rate limiting, temporary lockout, admin recovery
# --------------------------------------------------------------------------

def test_5_unauth_cannot_lockout_and_per_approver_lockout_with_admin_recovery(tmp_path):
    eng, cl, clk, _ = _fresh(tmp_path, lockout_sec=120)
    iid, req = _open(cl)

    # 10 unauthenticated requests cannot lock out anyone or abort the incident.
    for _ in range(10):
        r = cl.post(f"/api/incidents/{iid}/approve", json=_sub(req, approval_token="bad"))
        assert r.status_code == 401
    assert eng.get_incident(iid).state == S.AWAITING_HUMAN_APPROVAL

    # 5 bad attempts by approver 1 locks out ONLY approver 1.
    for _ in range(5):
        r = cl.post(
            f"/api/incidents/{iid}/approve",
            json=_sub(req, approval_token="bad"),
            headers=APPROVER_1_HEADERS,
        )
        assert r.status_code == 400
    assert eng.get_incident(iid).state == S.AWAITING_HUMAN_APPROVAL

    # Approver 1 is temporarily locked out (429) even with the right token.
    r_locked = cl.post(f"/api/incidents/{iid}/approve", json=_sub(req), headers=APPROVER_1_HEADERS)
    assert r_locked.status_code == 429
    assert any(e.event_type == "APPROVER_LOCKED_OUT" for e in eng.audit_trail(iid))

    # Approver 1 cannot unlock themselves (403).
    r_self_unlock = cl.post(
        f"/api/admin/incidents/{iid}/unlock",
        json={"approver_id": "synthetic-oncall-1"},
        headers=APPROVER_1_HEADERS,
    )
    assert r_self_unlock.status_code == 403

    # Controlled admin recovery unlocks approver 1.
    r_unlock = cl.post(
        f"/api/admin/incidents/{iid}/unlock",
        json={"approver_id": "synthetic-oncall-1"},
        headers=ADMIN_HEADERS,
    )
    assert r_unlock.status_code == 200
    assert r_unlock.json()["was_locked"] is True
    assert any(e.event_type == "ADMIN_APPROVER_UNLOCKED" for e in eng.audit_trail(iid))

    # Approver 2 (or unlocked approver 1) can now complete the approval.
    r_ok = cl.post(f"/api/incidents/{iid}/approve", json=_sub(req), headers=APPROVER_2_HEADERS)
    assert r_ok.status_code == 200
    assert r_ok.json()["final_state"] == "COMPLETED"


# --------------------------------------------------------------------------
# 6. Background expiry service (no user polling) & startup reconciliation
# --------------------------------------------------------------------------

def test_6_background_expiry_service_expires_without_any_request(tmp_path):
    eng, _, clk, mp = _fresh(tmp_path)
    app = create_app(eng, expiry_poll_interval_sec=0.02)

    with TestClient(app) as cl:
        assert cl.get("/health").json()["expiry_service_running"] is True
        iid, _ = _open(cl)
        clk.advance(601)
        # Send ZERO HTTP requests; wait for the background expiry service to act.
        deadline = time.monotonic() + 2.0
        while eng.get_incident(iid).state != S.ESCALATED and time.monotonic() < deadline:
            time.sleep(0.02)
        assert eng.get_incident(iid).state == S.ESCALATED
        assert eng.env.target.write_count == 0
        rec = MemoryStore(mp).find_by_incident(iid)
        assert rec is not None
        assert rec.human_decision == HumanDecision.TIMED_OUT

    # After context exit (shutdown), expiry thread has stopped cleanly.
    assert app.state.expiry_service.running is False


def test_6_startup_reconciles_already_expired_pending_approvals(tmp_path):
    eng, _, clk, mp = _fresh(tmp_path)
    iid = eng.create_incident().incident_id
    eng.investigate(iid)
    clk.advance(650)
    assert eng.get_incident(iid).state == S.AWAITING_HUMAN_APPROVAL

    svc = ApprovalExpiryService(eng, poll_interval_sec=10.0)
    svc.start()
    try:
        # Immediately reconciled on startup without waiting for poll interval!
        assert eng.get_incident(iid).state == S.ESCALATED
        assert MemoryStore(mp).find_by_incident(iid).human_decision == HumanDecision.TIMED_OUT
    finally:
        svc.stop()
    assert svc.running is False


# --------------------------------------------------------------------------
# 7. Memory recovery: partial salvage, full corrupt, BOM foreign JSON, reset backup, orphan lock
# --------------------------------------------------------------------------

def _rec(n: int) -> MemoryRecord:
    return MemoryRecord(
        incident_id=f"INC-rec{n:04d}",
        incident_signature="sig-0123456789abcdef",
        service_id="checkout-api",
        hypothesis="Commit a9f3c2d broke apply_discount",
        verification_status="VERIFIED",
        human_decision="APPROVED",
        remediation_outcome="SUCCEEDED",
        timestamp_utc=datetime(2026, 12, 12, 14, 0, tzinfo=timezone.utc),
    )


def test_7_partial_corruption_salvages_valid_records_and_reports_via_api_and_audit(tmp_path):
    eng, cl, _, mp = _fresh(tmp_path)
    store = eng.memory
    for n in range(1, 4):
        store.add(_rec(n))

    # Inject 1 corrupted entry into the valid file.
    doc = json.loads(mp.read_text(encoding="utf-8"))
    doc["entries"].append({"incident_id": "BAD"})
    mp.write_text(json.dumps(doc), encoding="utf-8")

    # API GET /api/memory recovers the 3 valid records and reports recovery without host paths.
    resp = cl.get("/api/memory")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["entries"]) == 3
    assert body["recovery"]["recovered_count"] == 3
    assert body["recovery"]["discarded_count"] == 1
    assert str(tmp_path) not in resp.text  # no filesystem path leaked
    assert any(p.name.startswith("memory.json.corrupt-") for p in mp.parent.iterdir())

    # Audit event emitted when engine loads recovered memory during triage.
    iid = eng.create_incident().incident_id
    eng.triage(iid)
    assert any(e.event_type == "MEMORY_RECOVERED" for e in eng.audit_trail(iid))


def test_7_safe_reset_backups_corrupted_file_and_protects_bom_foreign_json(tmp_path):
    mp = tmp_path / "memory.json"
    mp.write_text('{"entries": [{"broken":', encoding="utf-8")
    store = MemoryStore(mp)
    assert store.safe_reset() == 0
    assert any(p.name.startswith("memory.json.corrupt-") for p in tmp_path.iterdir())
    assert store.load() == []

    # BOM-prefixed foreign JSON MUST NOT be destroyed by safe_reset.
    foreign = tmp_path / "foreign.json"
    foreign.write_bytes(b'\xef\xbb\xbf{"important": "config"}')
    with pytest.raises(UnsafeResetError):
        MemoryStore(foreign).safe_reset()
    assert "important" in foreign.read_text(encoding="utf-8-sig")


def test_7_orphaned_lock_recovered_and_concurrent_writes_safe(tmp_path):
    mp = tmp_path / "memory.json"
    lock_file = tmp_path / "memory.json.lock"
    lock_file.write_text("99999:dead-nonce", encoding="utf-8")

    store = MemoryStore(mp, lock_timeout_sec=2.0, stale_lock_sec=0.05)
    assert store.add(_rec(1)) is True
    assert len(store.load()) == 1

    # Concurrent multi-threaded writes from independent store instances.
    errors: list[Exception] = []

    def writer(start: int):
        s = MemoryStore(mp, lock_timeout_sec=5.0, stale_lock_sec=2.0)
        for k in range(start, start + 15):
            try:
                s.add(_rec(k))
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

    threads = [threading.Thread(target=writer, args=(10 + i * 20,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert len(MemoryStore(mp).load()) == 61


# --------------------------------------------------------------------------
# 8. API error handling & auth on memory reset
# --------------------------------------------------------------------------

def test_8_malformed_approval_returns_400_and_memory_reset_requires_admin(tmp_path):
    eng, cl, _, _ = _fresh(tmp_path)
    iid, _ = _open(cl)

    # Malformed approval payload returns 400 (not 422 or 500) with consistent schema.
    r = cl.post(f"/api/incidents/{iid}/approve", json={"incident_id": iid}, headers=APPROVER_1_HEADERS)
    assert r.status_code == 400
    assert r.json()["error"] == "validation_error"
    assert str(tmp_path) not in r.text

    # Unauthenticated memory reset is rejected (401); admin succeeds (200).
    assert cl.post("/api/memory/reset").status_code == 401
    assert cl.post("/api/memory/reset", headers=APPROVER_1_HEADERS).status_code == 403
    ok = cl.post("/api/memory/reset", headers=ADMIN_HEADERS)
    assert ok.status_code == 200
