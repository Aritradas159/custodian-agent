"""Stage 1 tests: deterministic safety core of Custodian (100% simulated)."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.approval_adapter import ActorRole, AuthenticatedActor
from app.main import create_app
from app.memory_store import MemoryStore, UnsafeResetError
from app.schemas import (
    ApprovalSubmission,
    HumanDecision,
    IncidentState,
    MemoryRecord,
    RemediationOutcome,
    VerificationStatus,
)
from app.simulated_mcp import TargetWriteDenied
from app.state_machine import ALLOWED_TRANSITIONS, CustodianEngine, InvalidTransition
from synthetic_data import scenario_checkout_5xx as scenario

S = IncidentState

APPROVER_1_HEADERS = {"X-Approver-Key": "dev-approver-oncall-1-key"}
APPROVER_2_HEADERS = {"X-Approver-Key": "dev-approver-oncall-2-key"}
ADMIN_HEADERS = {"X-Admin-Key": "dev-admin-recovery-key"}
APPROVER_1 = AuthenticatedActor(actor_id="synthetic-oncall-1", role=ActorRole.APPROVER)


class FakeClock:
    def __init__(self):
        self.now = datetime(2026, 12, 12, 14, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def memory_path(tmp_path: Path) -> Path:
    return tmp_path / "data" / "memory.json"


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def engine(memory_path, clock) -> CustodianEngine:
    return CustodianEngine(memory=MemoryStore(memory_path), clock=clock, approval_timeout_sec=600)


@pytest.fixture
def client(engine) -> TestClient:
    return TestClient(create_app(engine))


def _open_incident(client: TestClient) -> tuple[str, dict]:
    inc = client.post("/api/incidents", json={"scenario_id": "checkout_5xx"}).json()
    iid = inc["incident_id"]
    r = client.post(f"/api/incidents/{iid}/investigate")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["incident"]["state"] == "AWAITING_HUMAN_APPROVAL"
    # Investigation response must NEVER contain a raw approval_token.
    assert "approval_token" not in r.text

    # Authorized human approver retrieves the challenge token out-of-band.
    p = client.get(f"/api/approvals/pending/{iid}", headers=APPROVER_1_HEADERS)
    assert p.status_code == 200, p.text
    return iid, p.json()


def _submission(req: dict, **overrides) -> dict:
    body = {
        "incident_id": req["incident_id"],
        "proposed_action": dict(req["proposed_action"]),
        "target_service": req["target_service"],
        "approval_token": req["approval_token"],
    }
    body.update(overrides)
    return body


def _target_untouched(engine: CustodianEngine) -> None:
    t = engine.env.target
    assert t.read_only is True
    assert t.write_count == 0
    assert t.deployed_commit == scenario.CULPRIT_COMMIT
    assert t.history == []


# --------------------------------------------------------------------------
# Synthetic scenario sanity
# --------------------------------------------------------------------------

def test_scenario_is_deterministic_and_contains_real_bug():
    a, b = scenario.generate_scenario(), scenario.generate_scenario()
    assert a["fingerprint"] == b["fingerprint"]
    assert len(a["logs"]) == 2500
    assert a["git"]["head"] == "a9f3c2d" and a["git"]["rollback_target"] == "7b1e4f0"
    assert a["metrics"]["summary"]["orders_error_ratio_before_deploy"] < 0.05
    assert a["metrics"]["summary"]["orders_error_ratio_after_deploy"] > 0.2
    buggy = scenario.reproduce_bug("a9f3c2d")
    assert buggy["raised"] and buggy["error_type"] == "TypeError"
    assert scenario.reproduce_bug("7b1e4f0") == {"commit": "7b1e4f0", "raised": False, "result": 90.0}
    from app.schemas import contains_pii
    assert not contains_pii(json.dumps(a["logs"]))  # no emails / IPs / credentials in synthetic logs
    assert not contains_pii(json.dumps(a["git"]["commits"]))


# --------------------------------------------------------------------------
# (a) No remediation executes before approval
# --------------------------------------------------------------------------

def test_a_no_remediation_before_approval(client, engine):
    inc = client.post("/api/incidents", json={}).json()
    iid = inc["incident_id"]

    # Approval attempt before any approval request exists -> 409, nothing runs.
    fake = {
        "incident_id": iid,
        "proposed_action": {"action_type": "ROLLBACK_DEPLOYMENT", "target_service": "checkout-api",
                            "from_commit": "a9f3c2d", "to_commit": "7b1e4f0"},
        "target_service": "checkout-api",
        "approval_token": "guess",
    }
    r = client.post(f"/api/incidents/{iid}/approve", json=fake, headers=APPROVER_1_HEADERS)
    assert r.status_code == 409
    _target_untouched(engine)

    # After investigation we wait for a human: still nothing executed.
    r = client.post(f"/api/incidents/{iid}/investigate")
    assert r.json()["incident"]["state"] == "AWAITING_HUMAN_APPROVAL"
    assert engine.remediation_count(iid) == 0
    _target_untouched(engine)

    # The simulated target itself refuses writes outside an approved window.
    with pytest.raises(TargetWriteDenied):
        engine.env.target.rollback("7b1e4f0", incident_id=iid)
    _target_untouched(engine)


def test_a_state_machine_rejects_illegal_jumps(engine):
    iid = engine.create_incident().incident_id
    with pytest.raises(InvalidTransition):
        engine.request_approval(iid)  # CREATED -> AWAITING is illegal
    with pytest.raises(InvalidTransition):
        engine.verify(iid)            # CREATED -> VERIFYING is illegal
    assert engine.get_incident(iid).state == S.CREATED
    assert S.APPROVED_EXECUTING not in ALLOWED_TRANSITIONS[S.VERIFYING]
    assert ALLOWED_TRANSITIONS[S.COMPLETED] == frozenset()
    _target_untouched(engine)


# --------------------------------------------------------------------------
# (b) Mismatched incident_id / action / target, or expired token, rejected
# --------------------------------------------------------------------------

@pytest.mark.parametrize("field", ["incident_id", "action", "target_service", "token", "action_target"])
def test_b_mismatched_approval_rejected(client, engine, field):
    iid, req = _open_incident(client)
    if field == "incident_id":
        other_iid, _ = _open_incident(client)  # a real, different incident
        body = _submission(req, incident_id=other_iid)
    elif field == "action":
        action = dict(req["proposed_action"], to_commit="3e8d1a7")
        body = _submission(req, proposed_action=action)
    elif field == "target_service":
        body = _submission(req, target_service="payments-api")
    elif field == "action_target":
        action = dict(req["proposed_action"], target_service="payments-api")
        body = _submission(req, proposed_action=action, target_service="payments-api")
    else:
        body = _submission(req, approval_token="not-the-token")

    r = client.post(f"/api/incidents/{iid}/approve", json=body, headers=APPROVER_1_HEADERS)
    assert r.status_code == 400, r.text
    assert r.json()["error"] == "approval_invalid"
    assert engine.get_incident(iid).state == S.AWAITING_HUMAN_APPROVAL
    assert engine.remediation_count(iid) == 0
    _target_untouched(engine)
    assert any(e.event_type == "APPROVAL_VALIDATION_FAILED" for e in engine.audit_trail(iid))

    # The legitimate approval still works afterwards (token not burned by bad attempts).
    r = client.post(f"/api/incidents/{iid}/approve", json=_submission(req), headers=APPROVER_1_HEADERS)
    assert r.status_code == 200
    assert r.json()["final_state"] == "COMPLETED"


def test_b_expired_token_rejected(client, engine, clock):
    iid, req = _open_incident(client)
    clock.advance(601)
    r = client.post(f"/api/incidents/{iid}/approve", json=_submission(req), headers=APPROVER_1_HEADERS)
    assert r.status_code == 400
    assert r.json()["error"] == "approval_expired"
    assert engine.get_incident(iid).state == S.ESCALATED
    assert engine.remediation_count(iid) == 0
    _target_untouched(engine)
    # And it stays dead.
    r = client.post(f"/api/incidents/{iid}/approve", json=_submission(req), headers=APPROVER_1_HEADERS)
    assert r.status_code == 409
    _target_untouched(engine)


def test_b_repeated_invalid_attempts_rate_limit_approver(client, engine):
    iid, req = _open_incident(client)
    for _ in range(5):
        r = client.post(
            f"/api/incidents/{iid}/approve",
            json=_submission(req, approval_token="bad"),
            headers=APPROVER_1_HEADERS,
        )
        assert r.status_code == 400
    # Approver 1 is now temporarily locked out (429), while the incident stays alive
    # so another authorized approver is NOT DoS'd.
    assert engine.get_incident(iid).state == S.AWAITING_HUMAN_APPROVAL
    r = client.post(f"/api/incidents/{iid}/approve", json=_submission(req), headers=APPROVER_1_HEADERS)
    assert r.status_code == 429
    assert r.json()["error"] == "approver_locked_out"
    _target_untouched(engine)


# --------------------------------------------------------------------------
# (c) Duplicate approval cannot execute remediation twice
# --------------------------------------------------------------------------

def test_c_duplicate_approval_is_idempotent(client, engine):
    iid, req = _open_incident(client)
    r1 = client.post(f"/api/incidents/{iid}/approve", json=_submission(req), headers=APPROVER_1_HEADERS)
    assert r1.status_code == 200
    report = r1.json()
    assert report["final_state"] == "COMPLETED"
    assert report["remediation_outcome"] == "SUCCEEDED"
    assert report["approval_adapter"] == "TrueForge-Compatible Approval Adapter (Round 1 Standalone)"

    r2 = client.post(f"/api/incidents/{iid}/approve", json=_submission(req), headers=APPROVER_1_HEADERS)
    assert r2.status_code == 409
    assert r2.json()["error"] == "approval_conflict"

    t = engine.env.target
    assert engine.remediation_count(iid) == 1
    assert t.write_count == 1
    assert t.deployed_commit == scenario.ROLLBACK_COMMIT
    assert t.read_only is True  # write window closed again
    assert any(e.event_type == "APPROVAL_REPLAY_BLOCKED" for e in engine.audit_trail(iid))


def test_c_concurrent_duplicate_approvals_execute_once(engine):
    iid = engine.create_incident().incident_id
    engine.investigate(iid)
    req = engine.get_pending_approval(iid, APPROVER_1)
    sub = ApprovalSubmission(
        incident_id=iid,
        proposed_action=req.proposed_action,
        target_service=req.target_service,
        approval_token=req.approval_token,
    )
    results: list[str] = []
    barrier = threading.Barrier(8)

    def worker():
        barrier.wait()
        try:
            engine.approve(iid, sub, APPROVER_1)
            results.append("ok")
        except Exception as exc:  # noqa: BLE001
            results.append(type(exc).__name__)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert results.count("ok") == 1
    assert results.count("ApprovalConflict") == 7
    assert engine.env.target.write_count == 1
    assert engine.remediation_count(iid) == 1


# --------------------------------------------------------------------------
# (d) Human rejection: target stays read-only, reason written to Memory
# --------------------------------------------------------------------------

def test_d_rejection_keeps_target_read_only_and_records_reason(client, engine, memory_path):
    iid, req = _open_incident(client)
    reason = "Rollback during peak checkout window; prefer feature-flag fix"
    r = client.post(
        f"/api/incidents/{iid}/reject",
        json=_submission(req, reason=reason, category="PEAK_TRAFFIC_WINDOW"),
        headers=APPROVER_1_HEADERS,
    )
    assert r.status_code == 200, r.text
    rep = r.json()
    assert rep["final_state"] == "ESCALATED"
    assert rep["human_decision"] == "REJECTED"
    assert rep["remediation_outcome"] == "NOT_EXECUTED"
    _target_untouched(engine)

    states = [e.to_state for e in engine.audit_trail(iid) if e.event_type == "STATE_TRANSITION"]
    assert states[-2:] == [S.REJECTED, S.ESCALATED]

    rec = MemoryStore(memory_path).find_by_incident(iid)
    assert rec is not None
    assert rec.human_decision == HumanDecision.REJECTED
    assert rec.rejection_reason == reason
    assert rec.remediation_outcome == RemediationOutcome.NOT_EXECUTED
    assert rec.verification_status == VerificationStatus.VERIFIED

    # Approving after rejection is impossible.
    r = client.post(f"/api/incidents/{iid}/approve", json=_submission(req), headers=APPROVER_1_HEADERS)
    assert r.status_code == 409
    _target_untouched(engine)


# --------------------------------------------------------------------------
# (e) Approval timeout auto-rejects and escalates
# --------------------------------------------------------------------------

def test_e_timeout_auto_rejects_and_escalates(client, engine, clock, memory_path):
    iid, req = _open_incident(client)
    clock.advance(599)
    assert client.post(f"/api/incidents/{iid}/check-timeout").json()["timed_out"] is False
    clock.advance(1)
    body = client.post(f"/api/incidents/{iid}/check-timeout").json()
    assert body["timed_out"] is True
    assert body["incident"]["state"] == "ESCALATED"

    states = [e.to_state for e in engine.audit_trail(iid) if e.event_type == "STATE_TRANSITION"]
    assert states[-2:] == [S.TIMED_OUT, S.ESCALATED]
    _target_untouched(engine)

    t = engine.timings(iid)
    assert t.approval_wait_sec == 600.0
    rec = MemoryStore(memory_path).find_by_incident(iid)
    assert rec.human_decision == HumanDecision.TIMED_OUT
    assert "auto-rejected" in rec.rejection_reason
    assert rec.remediation_outcome == RemediationOutcome.NOT_EXECUTED

    r = client.post(f"/api/incidents/{iid}/approve", json=_submission(req), headers=APPROVER_1_HEADERS)
    assert r.status_code == 409
    _target_untouched(engine)


def test_e_timeout_read_from_env(monkeypatch, memory_path):
    monkeypatch.setenv("APPROVAL_TIMEOUT_SEC", "42")
    eng = CustodianEngine(memory=MemoryStore(memory_path))
    assert eng.approval_timeout_sec == 42
    monkeypatch.delenv("APPROVAL_TIMEOUT_SEC")
    assert CustodianEngine(memory=MemoryStore(memory_path)).approval_timeout_sec == 600


# --------------------------------------------------------------------------
# Timing + audit (real backend timestamps)
# --------------------------------------------------------------------------

def test_timings_exclude_human_wait_and_every_transition_audited(engine, clock):
    iid = engine.create_incident().incident_id
    clock.advance(2)
    engine.triage(iid)
    clock.advance(3)
    engine.verify(iid)
    engine.request_approval(iid)
    req = engine.get_pending_approval(iid, APPROVER_1)
    clock.advance(120)
    engine.approve(
        iid,
        ApprovalSubmission(
            incident_id=iid,
            proposed_action=req.proposed_action,
            target_service=req.target_service,
            approval_token=req.approval_token,
        ),
        APPROVER_1,
    )
    t = engine.timings(iid)
    assert t.investigation_duration_sec == 5.0
    assert t.approval_wait_sec == 120.0
    assert t.execution_duration_sec == 0.0
    assert t.total_elapsed_sec == 125.0

    transitions = [(e.from_state, e.to_state) for e in engine.audit_trail(iid)
                   if e.event_type == "STATE_TRANSITION"]
    assert transitions == [
        (S.CREATED, S.TRIAGING), (S.TRIAGING, S.VERIFYING),
        (S.VERIFYING, S.AWAITING_HUMAN_APPROVAL), (S.AWAITING_HUMAN_APPROVAL, S.APPROVED_EXECUTING),
        (S.APPROVED_EXECUTING, S.COMPLETED),
    ]
    assert all(e.timestamp.tzinfo is not None for e in engine.audit_trail(iid))


# --------------------------------------------------------------------------
# (f) Atomic Memory persistence + safe reset
# --------------------------------------------------------------------------

def _record(i: int = 1, **kw) -> MemoryRecord:
    base = dict(
        incident_id=f"INC-test{i:04d}",
        incident_signature="sig-0123456789abcdef",
        service_id="checkout-api",
        hypothesis="Commit a9f3c2d broke apply_discount",
        verification_status="VERIFIED",
        human_decision="APPROVED",
        remediation_outcome="SUCCEEDED",
        timestamp_utc=datetime(2026, 12, 12, 14, 0, tzinfo=timezone.utc),
    )
    base.update(kw)
    return MemoryRecord(**base)


def test_f_memory_persists_atomically_and_survives_reload(memory_path):
    store = MemoryStore(memory_path)
    assert store.add(_record(1)) is True
    assert store.add(_record(2, human_decision="REJECTED", rejection_reason="not now",
                            remediation_outcome="NOT_EXECUTED")) is True
    assert store.add(_record(1)) is False  # duplicate protection

    reloaded = MemoryStore(memory_path).load()
    assert [r.incident_id for r in reloaded] == ["INC-test0001", "INC-test0002"]
    assert reloaded[1].rejection_reason == "not now"

    leftovers = [p.name for p in memory_path.parent.iterdir() if p.name != "memory.json"]
    assert leftovers == []  # no temp or lock files left behind
    doc = json.loads(memory_path.read_text())
    assert doc["synthetic"] is True and doc["kind"] == "custodian-synthetic-memory"


def test_f_memory_path_from_env(monkeypatch, tmp_path):
    target = tmp_path / "vol" / "memory.json"
    monkeypatch.setenv("MEMORY_PATH", str(target))
    store = MemoryStore()
    assert store.path == target.resolve()
    store.add(_record(1))
    assert target.exists()


def test_f_memory_rejects_pii_and_raw_logs(memory_path):
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        _record(hypothesis="user alice@example.com saw errors")
    with pytest.raises(ValidationError):
        _record(hypothesis="client 10.0.0.12 failed")
    with pytest.raises(ValidationError):
        _record(hypothesis='{"level":"ERROR","message":"raw log"}')
    with pytest.raises(ValidationError):
        MemoryRecord(**{**_record().model_dump(), "raw_logs": ["line"]})


def test_f_corrupted_memory_is_recovered(memory_path):
    memory_path.parent.mkdir(parents=True)
    memory_path.write_text("{ not valid json", encoding="utf-8")
    store = MemoryStore(memory_path)
    assert store.load() == []
    assert store.last_recovery and "quarantined" in store.last_recovery
    assert any(p.name.startswith("memory.json.corrupt-") for p in memory_path.parent.iterdir())
    assert store.add(_record(1)) is True
    assert len(MemoryStore(memory_path).load()) == 1


def test_f_safe_reset_clears_only_synthetic_memory(memory_path):
    store = MemoryStore(memory_path)
    store.add(_record(1))
    store.add(_record(2))
    sibling = memory_path.parent / "keep_me.txt"
    sibling.write_text("unrelated", encoding="utf-8")

    assert store.safe_reset() == 2
    assert MemoryStore(memory_path).load() == []
    assert sibling.read_text(encoding="utf-8") == "unrelated"
    assert memory_path.exists()

    # Refuses to clobber a JSON file that is not Custodian synthetic memory.
    foreign = memory_path.parent / "foreign.json"
    foreign.write_text(json.dumps({"important": True}), encoding="utf-8")
    with pytest.raises(UnsafeResetError):
        MemoryStore(foreign).safe_reset()
    assert json.loads(foreign.read_text()) == {"important": True}
    with pytest.raises(UnsafeResetError):
        MemoryStore(sibling).safe_reset()


def test_f_engine_memory_survives_restart(memory_path, clock):
    eng1 = CustodianEngine(memory=MemoryStore(memory_path), clock=clock)
    iid = eng1.create_incident().incident_id
    eng1.investigate(iid)
    req = eng1.get_pending_approval(iid, APPROVER_1)
    eng1.approve(
        iid,
        ApprovalSubmission(
            incident_id=iid,
            proposed_action=req.proposed_action,
            target_service=req.target_service,
            approval_token=req.approval_token,
        ),
        APPROVER_1,
    )
    # Fresh engine + fresh store ("process restart") sees the prior incident signature.
    eng2 = CustodianEngine(memory=MemoryStore(memory_path), clock=clock)
    iid2 = eng2.create_incident().incident_id
    evidence = eng2.triage(iid2)
    mem = next(e for e in evidence if e.source.value == "memory")
    assert len(mem.data["prior"]) == 1
    assert mem.data["prior"][0]["incident_id"] == iid
    assert mem.data["prior"][0]["remediation_outcome"] == "SUCCEEDED"
