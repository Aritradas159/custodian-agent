"""Hard execution state machine + HARD APPROVAL BOUNDARY (deterministic).

    CREATED -> TRIAGING -> VERIFYING -> AWAITING_HUMAN_APPROVAL ->
        APPROVED_EXECUTING -> COMPLETED
      | REJECTED  -> ESCALATED
      | TIMED_OUT -> ESCALATED
      | SAFETY_ABORTED   (reachable from any non-terminal working state)

Every safety decision, transition, permission check, rate limit, and approval
validation in this module is plain deterministic Python — no model output is
consulted.

Remediation can ONLY run through `CustodianEngine.approve()`, which requires:
  * an authenticated human approver distinct from the incident initiator
  * incident state == AWAITING_HUMAN_APPROVAL
  * matching incident_id, proposed_action and target_service
  * the single-use approval_token (only its SHA-256 is retained for validation)
  * now < expires_at  (APPROVAL_TIMEOUT_SEC, default 600)
  * re-validated execution policy under the global target execution lock
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Optional

from app.approval_adapter import (
    ActorRole,
    ApprovalAdapter,
    ApprovalAuthError,
    ApprovalForbiddenError,
    AuthenticatedActor,
    SelfApprovalForbiddenError,
    StandaloneApprovalAdapter,
)
from app.mcp_tools.opsnotify_mcp import EscalationTrigger, OpsNotifyMCP
from app.memory_store import MemoryStore
from app.state_store import SQLiteStateStore
from app.schemas import (
    APPROVAL_ADAPTER_LABEL,
    TERMINAL_STATES,
    ActionType,
    ApprovalChallengeSummary,
    ApprovalRequest,
    ApprovalSubmission,
    AuditEvent,
    Evidence,
    EvidenceSource,
    FinalReport,
    HumanDecision,
    Incident,
    IncidentState,
    MemoryRecord,
    ProposedAction,
    RejectionCategory,
    RejectionSubmission,
    RemediationOutcome,
    Severity,
    Timings,
    VerificationCheck,
    VerificationResult,
    VerificationStatus,
    ensure_utc,
    sanitize_rejection_reason,
    utcnow,
)
from app.simulated_mcp import SimulatedEnvironment
from synthetic_data import scenario_checkout_5xx as scenario

S = IncidentState

ALLOWED_TRANSITIONS: dict[IncidentState, frozenset[IncidentState]] = {
    S.CREATED: frozenset({S.TRIAGING, S.SAFETY_ABORTED}),
    S.TRIAGING: frozenset({S.VERIFYING, S.SAFETY_ABORTED}),
    S.VERIFYING: frozenset({S.AWAITING_HUMAN_APPROVAL, S.SAFETY_ABORTED}),
    S.AWAITING_HUMAN_APPROVAL: frozenset({S.APPROVED_EXECUTING, S.REJECTED, S.TIMED_OUT, S.SAFETY_ABORTED}),
    S.APPROVED_EXECUTING: frozenset({S.COMPLETED, S.SAFETY_ABORTED}),
    S.REJECTED: frozenset({S.ESCALATED}),
    S.TIMED_OUT: frozenset({S.ESCALATED}),
    S.COMPLETED: frozenset(),
    S.ESCALATED: frozenset(),
    S.SAFETY_ABORTED: frozenset(),
}

ALLOWED_ACTIONS = frozenset({ActionType.ROLLBACK_DEPLOYMENT})
MAX_INVALID_APPROVAL_ATTEMPTS = 5
DEFAULT_APPROVAL_TIMEOUT_SEC = 600
DEFAULT_LOCKOUT_DURATION_SEC = 120


# --------------------------------------------------------------------------
# Errors (each carries the HTTP status the API must return)
# --------------------------------------------------------------------------

class CustodianError(Exception):
    http_status = 400
    code = "custodian_error"


class IncidentNotFound(CustodianError):
    http_status = 404
    code = "incident_not_found"


class InvalidTransition(CustodianError):
    http_status = 409
    code = "invalid_state_transition"


class ApprovalInvalid(CustodianError):
    http_status = 400
    code = "approval_invalid"


class ApprovalExpired(CustodianError):
    http_status = 400
    code = "approval_expired"


class ApprovalConflict(CustodianError):
    http_status = 409
    code = "approval_conflict"


class ApproverLockedOut(CustodianError):
    http_status = 429
    code = "approver_locked_out"


def approval_timeout_from_env() -> int:
    raw = os.environ.get("APPROVAL_TIMEOUT_SEC", str(DEFAULT_APPROVAL_TIMEOUT_SEC))
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_APPROVAL_TIMEOUT_SEC
    return value if value > 0 else DEFAULT_APPROVAL_TIMEOUT_SEC


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def incident_signature(service_id: str, endpoint: str, symptom: str) -> str:
    return "sig-" + hashlib.sha256(f"{service_id}|{endpoint}|{symptom}".encode()).hexdigest()[:16]


@dataclass
class IncidentContext:
    incident: Incident
    evidence: list[Evidence] = field(default_factory=list)
    verification: Optional[VerificationResult] = None
    proposed_action: Optional[ProposedAction] = None
    token_hash: Optional[str] = None
    approval_issued_at: Optional[datetime] = None
    approval_expires_at: Optional[datetime] = None
    token_consumed: bool = False
    human_decision: HumanDecision = HumanDecision.NONE
    rejection_category: Optional[RejectionCategory] = None
    rejection_reason: Optional[str] = None
    remediation_outcome: RemediationOutcome = RemediationOutcome.NOT_EXECUTED
    remediation_executions: int = 0
    invalid_attempts_by_actor: dict[str, int] = field(default_factory=dict)
    locked_until_by_actor: dict[str, datetime] = field(default_factory=dict)
    awaiting_approval_at: Optional[datetime] = None
    decision_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    audit: list[AuditEvent] = field(default_factory=list)
    # Stage 2 structured report metadata (optional)
    stage2_meta: dict[str, Any] = field(default_factory=dict)

    @property
    def state(self) -> IncidentState:
        return self.incident.state


class CustodianEngine:
    def __init__(
        self,
        memory: MemoryStore,
        env: Optional[SimulatedEnvironment] = None,
        clock: Callable[[], datetime] = utcnow,
        approval_timeout_sec: Optional[int] = None,
        approval_adapter: Optional[ApprovalAdapter] = None,
        lockout_duration_sec: int = DEFAULT_LOCKOUT_DURATION_SEC,
        notifier: Optional[OpsNotifyMCP] = None,
        state_db_path: Optional[str | os.PathLike] = None,
    ):
        self.memory = memory
        self.env = env or SimulatedEnvironment()
        self.clock = clock
        self.approval_timeout_sec = approval_timeout_sec or approval_timeout_from_env()
        self.approval_adapter = approval_adapter or StandaloneApprovalAdapter()
        self.lockout_duration_sec = lockout_duration_sec
        self.notifier = notifier
        self._incidents: dict[str, IncidentContext] = {}
        # Out-of-band token delivery box for the Round 1 standalone adapter.
        # Tokens are NEVER returned by investigate() and are deleted on use/expiry/abort.
        self._pending_tokens: dict[str, str] = {}
        self._lock = threading.RLock()
        # Dedicated global execution lock guarding target state checks + mutations.
        self._target_exec_lock = threading.Lock()
        # Optional SQLite write-through persistence (enabled via state_db_path or STATE_DB_PATH).
        resolved_db = state_db_path if state_db_path is not None else os.environ.get("STATE_DB_PATH", "").strip()
        self._state_store: Optional[SQLiteStateStore] = SQLiteStateStore(resolved_db) if resolved_db else None
        if self._state_store is not None:
            loaded_inc, loaded_toks, target_row = self._state_store.load_all(IncidentContext)
            self._incidents.update(loaded_inc)
            self._pending_tokens.update(loaded_toks)
            if target_row and target_row["service_id"] == self.env.target.service_id:
                self.env.target.deployed_commit = target_row["deployed_commit"]
                self.env.target.write_count = target_row["write_count"]
                self.env.target.history = list(target_row["history"])

    def _persist(self, ctx: IncidentContext, *, include_target: bool = False) -> None:
        if self._state_store is None:
            return
        try:
            self._state_store.save_context(ctx, self._pending_tokens.get(ctx.incident.incident_id))
            if include_target:
                self._state_store.save_target(self.env.target)
        except Exception:
            # Never crash deterministic safety transitions on storage error.
            pass

    # ------------------------------------------------------------ helpers
    def _now(self) -> datetime:
        return ensure_utc(self.clock())

    def _ctx(self, incident_id: str) -> IncidentContext:
        ctx = self._incidents.get(incident_id)
        if ctx is None:
            raise IncidentNotFound(f"incident {incident_id!r} not found")
        return ctx

    def _audit(
        self,
        ctx: IncidentContext,
        event_type: str,
        *,
        from_state=None,
        to_state=None,
        actor: str = "custodian-backend",
        **details,
    ) -> AuditEvent:
        ev = AuditEvent(
            event_id=f"evt-{uuid.uuid4().hex[:12]}",
            incident_id=ctx.incident.incident_id,
            timestamp=self._now(),
            event_type=event_type,
            from_state=from_state,
            to_state=to_state,
            actor=actor,
            details=details,
        )
        ctx.audit.append(ev)
        self._persist(ctx)
        return ev

    def _transition(
        self,
        ctx: IncidentContext,
        to: IncidentState,
        actor: str = "custodian-backend",
        **details,
    ) -> None:
        frm = ctx.state
        if to not in ALLOWED_TRANSITIONS[frm]:
            self._audit(ctx, "TRANSITION_DENIED", from_state=frm, to_state=to, actor=actor, **details)
            raise InvalidTransition(f"transition {frm.value} -> {to.value} is not allowed")
        ctx.incident.state = to
        now = self._now()
        if to == S.AWAITING_HUMAN_APPROVAL:
            ctx.awaiting_approval_at = now
        if to in TERMINAL_STATES:
            ctx.finished_at = now
            self._pending_tokens.pop(ctx.incident.incident_id, None)
        self._audit(ctx, "STATE_TRANSITION", from_state=frm, to_state=to, actor=actor, **details)
        if to in TERMINAL_STATES:
            self._remember(ctx)

    def _require_state(self, ctx: IncidentContext, *states: IncidentState) -> None:
        if ctx.state not in states:
            raise InvalidTransition(
                f"incident is {ctx.state.value}; operation requires {', '.join(s.value for s in states)}"
            )

    def _remember(self, ctx: IncidentContext) -> None:
        try:
            v = ctx.verification
            record = MemoryRecord(
                incident_id=ctx.incident.incident_id,
                incident_signature=ctx.incident.signature,
                service_id=ctx.incident.service_id,
                hypothesis=(v.hypothesis if v else "no hypothesis formed")[:500],
                verification_status=v.status if v else VerificationStatus.NOT_RUN,
                human_decision=ctx.human_decision,
                rejection_category=ctx.rejection_category,
                rejection_reason=ctx.rejection_reason,
                remediation_outcome=ctx.remediation_outcome,
                timestamp_utc=self._now(),
            )
            added = self.memory.add(record)
            self._audit(
                ctx,
                "MEMORY_WRITTEN" if added else "MEMORY_DUPLICATE_SKIPPED",
                signature=record.incident_signature,
            )
        except Exception as exc:  # persistence failure must never alter safety state or crash caller
            self._audit(ctx, "MEMORY_WRITE_FAILED", error=type(exc).__name__)

    def _notify(self, ctx: IncidentContext, trigger: EscalationTrigger, reason: str) -> None:
        if self.notifier is None:
            return
        try:
            rec = self.notifier.send_escalation(
                incident_id=ctx.incident.incident_id,
                trigger=trigger,
                reason=reason,
                timestamp=self._now(),
            )
            self._audit(
                ctx,
                "OPSNOTIFY_ESCALATED",
                notification_id=rec.notification_id,
                trigger=trigger.value,
                status=rec.status,
            )
        except Exception as exc:
            self._audit(ctx, "OPSNOTIFY_FAILED", error=type(exc).__name__)

    def record_audit_event(
        self,
        incident_id: str,
        event_type: str,
        actor: str = "custodian-backend",
        details: Optional[dict[str, Any]] = None,
    ) -> AuditEvent:
        with self._lock:
            ctx = self._ctx(incident_id)
            return self._audit(ctx, event_type, actor=actor, **(details or {}))

    def begin_triage(self, incident_id: str) -> None:
        with self._lock:
            self._transition(self._ctx(incident_id), S.TRIAGING)

    def begin_verifying(self, incident_id: str) -> None:
        with self._lock:
            self._transition(self._ctx(incident_id), S.VERIFYING)

    def set_evidence(self, incident_id: str, evidence: list[Evidence]) -> None:
        with self._lock:
            self._ctx(incident_id).evidence = list(evidence)

    def set_verification(self, incident_id: str, verification: VerificationResult) -> None:
        with self._lock:
            self._ctx(incident_id).verification = verification

    def set_stage2_meta(self, incident_id: str, **meta: Any) -> None:
        with self._lock:
            self._ctx(incident_id).stage2_meta.update(meta)

    def list_incidents(self) -> list[Incident]:
        with self._lock:
            return [ctx.incident.model_copy() for ctx in self._incidents.values()]

    def reset_synthetic_state(self) -> dict[str, int]:
        with self._target_exec_lock:
            with self._lock:
                incidents_cleared = len(self._incidents)
                self._incidents.clear()
                self._pending_tokens.clear()
                self.env.target.reset_synthetic()
                if self._state_store is not None:
                    self._state_store.clear_all()
                memory_removed = self.memory.safe_reset()
                notifications_removed = self.notifier.reset() if self.notifier is not None else 0
                return {
                    "incidents_cleared": incidents_cleared,
                    "memory_removed": memory_removed,
                    "notifications_removed": notifications_removed,
                }

    def _abort(self, ctx: IncidentContext, reason: str, actor: str = "custodian-backend") -> None:
        self._pending_tokens.pop(ctx.incident.incident_id, None)
        self._transition(ctx, S.SAFETY_ABORTED, actor=actor, reason=reason)

    # ---------------------------------------------------------- lifecycle
    def create_incident(
        self,
        scenario_id: str = scenario.SCENARIO_ID,
        initiated_by: str = "synthetic-triage-agent",
    ) -> Incident:
        if scenario_id != scenario.SCENARIO_ID:
            raise CustodianError(f"unknown synthetic scenario {scenario_id!r}")
        with self._lock:
            now = self._now()
            incident = Incident(
                incident_id=f"INC-{uuid.uuid4().hex[:12]}",
                scenario_id=scenario_id,
                service_id=scenario.SERVICE_ID,
                title=f"{scenario.SERVICE_ID} {scenario.FAILING_ENDPOINT} 5xx spike (synthetic)",
                severity=Severity.SEV2,
                signature=incident_signature(scenario.SERVICE_ID, scenario.FAILING_ENDPOINT, "http_5xx_spike"),
                initiated_by=initiated_by,
                state=S.CREATED,
                created_at=now,
            )
            ctx = IncidentContext(incident=incident)
            self._incidents[incident.incident_id] = ctx
            self._audit(
                ctx,
                "INCIDENT_CREATED",
                to_state=S.CREATED,
                actor=initiated_by,
                scenario_id=scenario_id,
            )
            return incident.model_copy()

    def triage(self, incident_id: str) -> list[Evidence]:
        with self._lock:
            ctx = self._ctx(incident_id)
            self._transition(ctx, S.TRIAGING)
            env, now = self.env, self._now()
            svc, ep = ctx.incident.service_id, scenario.FAILING_ENDPOINT
            log_sum = env.logs.error_summary(svc, ep)
            ctx.evidence = [
                Evidence(
                    evidence_id="ev-logs",
                    source=EvidenceSource.LOGS,
                    collected_at=now,
                    interface=env.logs.label,
                    summary=f"{log_sum['endpoint_5xx_count']} 5xx on {ep}; dominant "
                    f"{log_sum['dominant_error_type']} ({log_sum['dominant_error_count']})",
                    data=log_sum,
                ),
                Evidence(
                    evidence_id="ev-metrics",
                    source=EvidenceSource.METRICS,
                    collected_at=now,
                    interface=env.metrics.label,
                    summary="orders error ratio before/after deploy",
                    data={**env.metrics.summary(), "first_spike_minute": env.metrics.first_spike_minute()},
                ),
                Evidence(
                    evidence_id="ev-git",
                    source=EvidenceSource.GIT,
                    collected_at=now,
                    interface=env.git.label,
                    summary=f"deployed HEAD {env.git.head}; previous {env.git.rollback_target}",
                    data={
                        "head": env.git.head,
                        "rollback_target": env.git.rollback_target,
                        "deployments": env.git.deployments(),
                        "head_commit": env.git.commit(env.git.head),
                        "head_diff": env.git.diff(env.git.head),
                    },
                ),
            ]
            prior = [r for r in self._safe_memory_load(ctx) if r.incident_signature == ctx.incident.signature]
            ctx.evidence.append(
                Evidence(
                    evidence_id="ev-memory",
                    source=EvidenceSource.MEMORY,
                    collected_at=now,
                    interface="Synthetic Memory",
                    summary=f"{len(prior)} prior synthetic incident(s) with this signature",
                    data={"prior": [r.model_dump(mode="json") for r in prior]},
                )
            )
            self._audit(ctx, "EVIDENCE_COLLECTED", sources=[e.source.value for e in ctx.evidence])
            return list(ctx.evidence)

    def _safe_memory_load(self, ctx: Optional[IncidentContext] = None) -> list[MemoryRecord]:
        try:
            records = self.memory.load()
            recovery = self.memory.last_recovery_info
            if ctx is not None and recovery is not None:
                self._audit(
                    ctx,
                    "MEMORY_RECOVERED",
                    quarantined_filename=recovery.quarantined_filename,
                    reason=recovery.reason,
                    recovered_count=recovery.recovered_count,
                    discarded_count=recovery.discarded_count,
                )
            return records
        except Exception as exc:
            if ctx is not None:
                self._audit(ctx, "MEMORY_LOAD_FAILED", error=type(exc).__name__)
            return []

    def verify(self, incident_id: str) -> VerificationResult:
        with self._lock:
            ctx = self._ctx(incident_id)
            self._transition(ctx, S.VERIFYING)
            env = self.env
            logs = next(e.data for e in ctx.evidence if e.source == EvidenceSource.LOGS)
            metrics = next(e.data for e in ctx.evidence if e.source == EvidenceSource.METRICS)
            head, rollback = env.git.head, env.git.rollback_target
            head_commit = env.git.commit(head)
            head_deploy = next(d for d in env.git.deployments() if d["commit"] == head)["deployed_at"]
            deploy_minute = head_deploy.replace("+00:00", "Z")
            spike = metrics.get("first_spike_minute")
            stack_files = {f["file"] for f in logs["dominant_stack"]}
            repro_head = scenario.reproduce_bug(head)
            repro_rollback = scenario.reproduce_bug(rollback)

            checks = [
                VerificationCheck(
                    name="spike_starts_after_suspect_deploy",
                    passed=bool(spike)
                    and spike >= deploy_minute
                    and metrics["orders_error_ratio_before_deploy"] < 0.05
                    and metrics["orders_error_ratio_after_deploy"] >= 0.05,
                    detail=f"first spike {spike}, deploy {deploy_minute}, ratio "
                    f"{metrics['orders_error_ratio_before_deploy']} -> {metrics['orders_error_ratio_after_deploy']}",
                ),
                VerificationCheck(
                    name="errors_only_on_suspect_commit",
                    passed=logs["commits_seen_in_errors"] == [head],
                    detail=f"commits in 500 errors: {logs['commits_seen_in_errors']}",
                ),
                VerificationCheck(
                    name="stack_trace_in_changed_file",
                    passed=bool(stack_files & set(head_commit["files_changed"])),
                    detail=f"stack files {sorted(stack_files)} vs changed {head_commit['files_changed']}",
                ),
                VerificationCheck(
                    name="bug_reproduces_on_suspect_commit",
                    passed=repro_head["raised"]
                    and repro_head.get("error_type") == logs["dominant_error_type"]
                    and repro_head.get("error_message") == logs["dominant_error_message"],
                    detail=f"{repro_head}",
                ),
                VerificationCheck(
                    name="rollback_target_is_clean",
                    passed=not repro_rollback["raised"],
                    detail=f"{repro_rollback}",
                ),
            ]
            passed = sum(c.passed for c in checks)
            status = VerificationStatus.VERIFIED if passed == len(checks) else VerificationStatus.UNVERIFIED
            hypothesis = (
                f"Commit {head} ({head_commit['message']}) changed {scenario.BUG_FILE}; "
                f"{scenario.BUG_FUNCTION} raises {logs['dominant_error_type']} for legacy coupons, "
                f"causing {scenario.FAILING_ENDPOINT} 5xx on {ctx.incident.service_id}. "
                f"Rollback to {rollback} is clean."
            )
            ctx.verification = VerificationResult(
                hypothesis=hypothesis,
                suspected_commit=head,
                rollback_target=rollback,
                status=status,
                checks=checks,
                checks_passed=passed,
                checks_total=len(checks),
                verified_at=self._now(),
            )
            self._audit(
                ctx,
                "VERIFICATION_FINISHED",
                status=status.value,
                checks_passed=passed,
                checks_total=len(checks),
            )
            if status != VerificationStatus.VERIFIED:
                self._abort(ctx, "verification failed; refusing to propose remediation")
            return ctx.verification

    def request_approval(self, incident_id: str) -> ApprovalChallengeSummary:
        """Create an approval challenge and return a token-free summary to the initiator."""
        with self._lock:
            ctx = self._ctx(incident_id)
            self._require_state(ctx, S.VERIFYING)
            v = ctx.verification
            if v is None or v.status != VerificationStatus.VERIFIED:
                self._abort(ctx, "approval requested without verified hypothesis")
                raise InvalidTransition("cannot request approval without a VERIFIED hypothesis")
            action = ProposedAction(
                action_type=ActionType.ROLLBACK_DEPLOYMENT,
                target_service=ctx.incident.service_id,
                from_commit=v.suspected_commit,
                to_commit=v.rollback_target,
            )
            violation = self._policy_violation(ctx, action)
            if violation:
                self._abort(ctx, violation)
                raise InvalidTransition(f"safety policy violation: {violation}")
            token = secrets.token_urlsafe(32)
            now = self._now()
            ctx.proposed_action = action
            ctx.token_hash = _hash_token(token)
            ctx.token_consumed = False
            ctx.approval_issued_at = now
            ctx.approval_expires_at = now + timedelta(seconds=self.approval_timeout_sec)
            self._pending_tokens[incident_id] = token
            self._transition(
                ctx,
                S.AWAITING_HUMAN_APPROVAL,
                proposed_action=action.canonical(),
                expires_at=ctx.approval_expires_at.isoformat(),
            )
            return ApprovalChallengeSummary(
                incident_id=ctx.incident.incident_id,
                proposed_action=action,
                target_service=action.target_service,
                issued_at=now,
                expires_at=ctx.approval_expires_at,
                timeout_sec=self.approval_timeout_sec,
            )

    def get_pending_approval(self, incident_id: str, approver: AuthenticatedActor) -> ApprovalRequest:
        """Deliver a pending approval challenge (with token) ONLY to an authorized human approver."""
        with self._lock:
            ctx = self._ctx(incident_id)
            self.approval_adapter.ensure_not_self_approval(ctx.incident.initiated_by, approver)
            if ctx.state == S.AWAITING_HUMAN_APPROVAL and self._now() >= ctx.approval_expires_at:
                self._expire(ctx)
                raise ApprovalExpired("approval window expired; incident auto-rejected and escalated")
            if ctx.state != S.AWAITING_HUMAN_APPROVAL or ctx.token_consumed:
                raise ApprovalConflict(f"incident is {ctx.state.value}; no pending approval available")
            token = self._pending_tokens.get(incident_id)
            if not token:
                raise ApprovalConflict("approval token no longer available")
            self._audit(
                ctx,
                "APPROVAL_CHALLENGE_DELIVERED",
                actor=approver.actor_id,
                adapter=APPROVAL_ADAPTER_LABEL,
            )
            return ApprovalRequest(
                incident_id=ctx.incident.incident_id,
                proposed_action=ctx.proposed_action,
                target_service=ctx.proposed_action.target_service,
                approval_token=token,
                issued_at=ctx.approval_issued_at,
                expires_at=ctx.approval_expires_at,
                timeout_sec=self.approval_timeout_sec,
            )

    def list_pending_approvals(self, approver: AuthenticatedActor) -> list[ApprovalChallengeSummary]:
        """List pending approvals eligible for this authenticated approver."""
        if approver.role != ActorRole.APPROVER:
            raise ApprovalForbiddenError("caller does not hold approver role")
        with self._lock:
            self.sweep_timeouts()
            pending: list[ApprovalChallengeSummary] = []
            for ctx in self._incidents.values():
                if (
                    ctx.state == S.AWAITING_HUMAN_APPROVAL
                    and not ctx.token_consumed
                    and ctx.incident.initiated_by != approver.actor_id
                ):
                    pending.append(
                        ApprovalChallengeSummary(
                            incident_id=ctx.incident.incident_id,
                            proposed_action=ctx.proposed_action,
                            target_service=ctx.proposed_action.target_service,
                            issued_at=ctx.approval_issued_at,
                            expires_at=ctx.approval_expires_at,
                            timeout_sec=self.approval_timeout_sec,
                        )
                    )
            return pending

    def investigate(self, incident_id: str) -> Optional[ApprovalChallengeSummary]:
        """Run triage -> verification -> approval challenge (token-free summary). Returns None if aborted."""
        self.triage(incident_id)
        v = self.verify(incident_id)
        if v.status != VerificationStatus.VERIFIED:
            return None
        return self.request_approval(incident_id)

    def _policy_violation(self, ctx: IncidentContext, action: ProposedAction) -> Optional[str]:
        if action.action_type not in ALLOWED_ACTIONS:
            return f"action {action.action_type.value} not in allowlist"
        if action.target_service != ctx.incident.service_id or action.target_service != self.env.target.service_id:
            return "target_service does not match incident service"
        if action.from_commit != self.env.target.deployed_commit:
            return "from_commit is not the currently deployed commit"
        if action.to_commit == action.from_commit:
            return "rollback target equals current commit"
        if action.to_commit == self.env.target.deployed_commit:
            return "target is already at the requested rollback commit"
        if action.to_commit != self.env.git.rollback_target:
            return "to_commit is not the recorded last-known-good deployment"
        return None

    # --------------------------------------------------- approval boundary
    def _validate_submission(
        self,
        ctx: IncidentContext,
        path_incident_id: str,
        sub: ApprovalSubmission,
        approver: AuthenticatedActor,
    ) -> None:
        self.approval_adapter.ensure_not_self_approval(ctx.incident.initiated_by, approver)
        actor_id = approver.actor_id
        now = self._now()

        # Check per-approver temporary lockout first.
        locked_until = ctx.locked_until_by_actor.get(actor_id)
        if locked_until is not None:
            if now < locked_until:
                self._audit(
                    ctx,
                    "APPROVER_LOCKOUT_BLOCKED",
                    actor=actor_id,
                    locked_until=locked_until.isoformat(),
                )
                raise ApproverLockedOut("approver is temporarily locked out due to repeated invalid attempts")
            # Lockout expired naturally; reset counter.
            ctx.locked_until_by_actor.pop(actor_id, None)
            ctx.invalid_attempts_by_actor.pop(actor_id, None)

        if ctx.token_consumed:
            self._audit(ctx, "APPROVAL_REPLAY_BLOCKED", actor=actor_id)
            raise ApprovalConflict("approval token already used; remediation will not run again")
        if ctx.state != S.AWAITING_HUMAN_APPROVAL:
            self._audit(ctx, "APPROVAL_WRONG_STATE", actor=actor_id, state=ctx.state.value)
            raise ApprovalConflict(f"incident is {ctx.state.value}, not AWAITING_HUMAN_APPROVAL")
        if now >= ctx.approval_expires_at:
            self._expire(ctx)
            raise ApprovalExpired("approval window expired; incident auto-rejected and escalated")

        problems = []
        if sub.approver is not None and sub.approver != actor_id:
            problems.append("approver identity mismatch")
        if sub.incident_id != path_incident_id or sub.incident_id != ctx.incident.incident_id:
            problems.append("incident_id mismatch")
        if not ctx.token_hash or not hmac.compare_digest(_hash_token(sub.approval_token), ctx.token_hash):
            problems.append("approval_token invalid")
        if sub.proposed_action != ctx.proposed_action:
            problems.append("proposed_action mismatch")
        if (
            sub.target_service != ctx.proposed_action.target_service
            or sub.proposed_action.target_service != sub.target_service
        ):
            problems.append("target_service mismatch")
        if problems:
            attempts = ctx.invalid_attempts_by_actor.get(actor_id, 0) + 1
            ctx.invalid_attempts_by_actor[actor_id] = attempts
            self._audit(
                ctx,
                "APPROVAL_VALIDATION_FAILED",
                actor=actor_id,
                problem_count=len(problems),
                attempt=attempts,
            )
            if attempts >= MAX_INVALID_APPROVAL_ATTEMPTS:
                locked_until = now + timedelta(seconds=self.lockout_duration_sec)
                ctx.locked_until_by_actor[actor_id] = locked_until
                self._audit(
                    ctx,
                    "APPROVER_LOCKED_OUT",
                    actor=actor_id,
                    locked_until=locked_until.isoformat(),
                    attempts=attempts,
                )
            raise ApprovalInvalid("approval validation failed")

    def approve(
        self,
        incident_id: str,
        sub: ApprovalSubmission,
        approver: AuthenticatedActor,
    ) -> FinalReport:
        """The ONLY code path that can execute remediation."""
        if not isinstance(approver, AuthenticatedActor):
            raise ApprovalAuthError("authenticated approver identity required")
        with self._target_exec_lock:
            with self._lock:
                ctx = self._ctx(incident_id)
                self._validate_submission(ctx, incident_id, sub, approver)
                action = ctx.proposed_action

                # Revalidate execution policy atomically right before execution
                # to prevent cross-incident duplicate or no-op remediations.
                violation = self._policy_violation(ctx, action)
                if violation is not None:
                    ctx.token_consumed = True
                    self._pending_tokens.pop(incident_id, None)
                    ctx.rejection_category = RejectionCategory.SAFETY_POLICY_ABORT
                    ctx.rejection_reason = f"blocked at execution: {violation}"[:300]
                    self._audit(
                        ctx,
                        "EXECUTION_POLICY_REJECTED",
                        actor=approver.actor_id,
                        reason=violation,
                        deployed_commit=self.env.target.deployed_commit,
                    )
                    self._abort(ctx, f"execution policy rejected: {violation}", actor=approver.actor_id)
                    raise ApprovalConflict(f"remediation blocked by execution policy: {violation}")

                ctx.token_consumed = True  # single-use: burned before any side effect
                self._pending_tokens.pop(incident_id, None)
                ctx.human_decision = HumanDecision.APPROVED
                ctx.decision_at = self._now()
                self._audit(
                    ctx,
                    "HUMAN_APPROVED",
                    actor=approver.actor_id,
                    adapter=APPROVAL_ADAPTER_LABEL,
                )
                self._transition(ctx, S.APPROVED_EXECUTING, actor=approver.actor_id)
                target = self.env.target
                try:
                    with target._write_window():
                        result = target.rollback(
                            action.to_commit,
                            incident_id=incident_id,
                            expected_from_commit=action.from_commit,
                        )
                    ctx.remediation_executions += 1
                    post = scenario.reproduce_bug(target.deployed_commit)
                    if post["raised"] or target.deployed_commit != action.to_commit:
                        raise RuntimeError(f"post-remediation check failed: {post}")
                except Exception as exc:
                    ctx.remediation_outcome = RemediationOutcome.FAILED
                    self._audit(ctx, "REMEDIATION_FAILED", error=type(exc).__name__)
                    self._abort(ctx, "remediation failed")
                    return self.report(incident_id)
                ctx.remediation_outcome = RemediationOutcome.SUCCEEDED
                self._audit(ctx, "REMEDIATION_EXECUTED", result=result, post_check=post)
                self._persist(ctx, include_target=True)
                self._transition(ctx, S.COMPLETED)
                return self.report(incident_id)

    def reject(
        self,
        incident_id: str,
        sub: RejectionSubmission,
        approver: AuthenticatedActor,
    ) -> FinalReport:
        if not isinstance(approver, AuthenticatedActor):
            raise ApprovalAuthError("authenticated approver identity required")
        with self._lock:
            ctx = self._ctx(incident_id)
            self._validate_submission(ctx, incident_id, sub, approver)
            # Validate & sanitize rejection reason BEFORE consuming token or mutating state.
            try:
                clean_reason = sanitize_rejection_reason(sub.reason)
            except ValueError as exc:
                self._audit(
                    ctx,
                    "REJECTION_REASON_INVALID",
                    actor=approver.actor_id,
                    error=str(exc),
                )
                raise ApprovalInvalid(str(exc)) from exc

            ctx.token_consumed = True
            self._pending_tokens.pop(incident_id, None)
            ctx.human_decision = HumanDecision.REJECTED
            ctx.rejection_category = sub.category
            ctx.rejection_reason = clean_reason
            ctx.decision_at = self._now()
            self._audit(
                ctx,
                "HUMAN_REJECTED",
                actor=approver.actor_id,
                adapter=APPROVAL_ADAPTER_LABEL,
                category=sub.category.value,
                reason=clean_reason,
            )
            self._transition(ctx, S.REJECTED, actor=approver.actor_id)
            self._transition(ctx, S.ESCALATED, reason="human rejected proposed remediation")
            self._notify(ctx, EscalationTrigger.HUMAN_REJECTION, f"Human rejected remediation: {clean_reason}")
            return self.report(incident_id)

    def admin_unlock_approver(
        self,
        incident_id: str,
        target_approver_id: str,
        admin: AuthenticatedActor,
    ) -> dict[str, object]:
        """Controlled administrative recovery path for a temporarily locked-out approver."""
        if not isinstance(admin, AuthenticatedActor) or admin.role != ActorRole.ADMIN:
            raise ApprovalForbiddenError("admin role required for approver unlock")
        if admin.actor_id == target_approver_id:
            raise SelfApprovalForbiddenError("admin cannot unlock their own identity")
        with self._lock:
            ctx = self._ctx(incident_id)
            if ctx.state != S.AWAITING_HUMAN_APPROVAL:
                raise ApprovalConflict(f"cannot unlock approver when incident is {ctx.state.value}")
            was_locked = target_approver_id in ctx.locked_until_by_actor
            ctx.locked_until_by_actor.pop(target_approver_id, None)
            ctx.invalid_attempts_by_actor.pop(target_approver_id, None)
            self._audit(
                ctx,
                "ADMIN_APPROVER_UNLOCKED",
                actor=admin.actor_id,
                target_approver=target_approver_id,
                was_locked=was_locked,
            )
            return {
                "incident_id": incident_id,
                "unlocked_approver": target_approver_id,
                "was_locked": was_locked,
            }

    def _expire(self, ctx: IncidentContext) -> None:
        ctx.token_consumed = True
        self._pending_tokens.pop(ctx.incident.incident_id, None)
        ctx.human_decision = HumanDecision.TIMED_OUT
        ctx.rejection_category = RejectionCategory.TIMEOUT_AUTO_REJECT
        ctx.rejection_reason = f"auto-rejected: no human decision within {self.approval_timeout_sec}s"
        ctx.decision_at = ctx.approval_expires_at
        self._transition(ctx, S.TIMED_OUT, reason="approval timeout")
        self._transition(ctx, S.ESCALATED, reason="approval timed out; escalating to on-call")
        self._notify(ctx, EscalationTrigger.APPROVAL_TIMEOUT, ctx.rejection_reason)

    def check_timeout(self, incident_id: str) -> bool:
        with self._lock:
            ctx = self._ctx(incident_id)
            if ctx.state == S.AWAITING_HUMAN_APPROVAL and self._now() >= ctx.approval_expires_at:
                self._expire(ctx)
                return True
            return False

    def sweep_timeouts(self) -> list[str]:
        with self._lock:
            return [i for i in list(self._incidents) if self.check_timeout(i)]

    def safety_abort(self, incident_id: str, reason: str) -> FinalReport:
        with self._lock:
            ctx = self._ctx(incident_id)
            if ctx.state == S.AWAITING_HUMAN_APPROVAL:
                ctx.token_consumed = True
                self._pending_tokens.pop(incident_id, None)
            self._abort(ctx, reason)
            return self.report(incident_id)

    # ------------------------------------------------------------ queries
    def get_incident(self, incident_id: str) -> Incident:
        with self._lock:
            return self._ctx(incident_id).incident.model_copy()

    def audit_trail(self, incident_id: str) -> list[AuditEvent]:
        with self._lock:
            return list(self._ctx(incident_id).audit)

    def remediation_count(self, incident_id: str) -> int:
        with self._lock:
            return self._ctx(incident_id).remediation_executions

    def timings(self, incident_id: str) -> Timings:
        with self._lock:
            ctx = self._ctx(incident_id)
            c = ctx.incident.created_at

            def secs(a: Optional[datetime], b: Optional[datetime]) -> Optional[float]:
                return round((b - a).total_seconds(), 3) if a and b else None

            investigation_end = ctx.awaiting_approval_at or (
                ctx.finished_at if ctx.decision_at is None else None
            )
            return Timings(
                created_at=c,
                awaiting_approval_at=ctx.awaiting_approval_at,
                decision_at=ctx.decision_at,
                finished_at=ctx.finished_at,
                investigation_duration_sec=secs(c, investigation_end),
                approval_wait_sec=secs(ctx.awaiting_approval_at, ctx.decision_at),
                execution_duration_sec=secs(ctx.decision_at, ctx.finished_at)
                if ctx.human_decision == HumanDecision.APPROVED
                else None,
                total_elapsed_sec=secs(c, ctx.finished_at),
            )

    def report(self, incident_id: str) -> FinalReport:
        with self._lock:
            ctx = self._ctx(incident_id)
            meta = ctx.stage2_meta
            actions_performed = list(meta.get("actions_performed", []))
            actions_not_performed = list(meta.get("actions_not_performed", []))
            if ctx.remediation_outcome == RemediationOutcome.SUCCEEDED and ctx.proposed_action is not None:
                entry = f"Executed approved simulated revert: {ctx.proposed_action.canonical()}"
                if entry not in actions_performed:
                    actions_performed.append(entry)
            else:
                if ctx.proposed_action is not None:
                    entry = (
                        f"Did NOT execute {ctx.proposed_action.canonical()} "
                        f"(state={ctx.state.value}, decision={ctx.human_decision.value})"
                    )
                else:
                    entry = f"No remediation proposed or executed (state={ctx.state.value})"
                if entry not in actions_not_performed:
                    actions_not_performed.append(entry)

            return FinalReport(
                incident=ctx.incident.model_copy(),
                final_state=ctx.state,
                evidence=list(ctx.evidence),
                verification=ctx.verification,
                proposed_action=ctx.proposed_action,
                human_decision=ctx.human_decision,
                rejection_category=ctx.rejection_category,
                rejection_reason=ctx.rejection_reason,
                remediation_outcome=ctx.remediation_outcome,
                timings=self.timings(incident_id),
                audit_trail=list(ctx.audit),
                confirmed_facts=list(meta.get("confirmed_facts", [])),
                hypotheses=list(meta.get("hypotheses", [])),
                missing_evidence=list(meta.get("missing_evidence", [])),
                confidence_level=meta.get("confidence_level", "HIGH" if ctx.verification and ctx.verification.status == VerificationStatus.VERIFIED else "NONE"),
                verification_result=meta.get("verification_result"),
                actions_performed=actions_performed,
                actions_not_performed=actions_not_performed,
                context_engineering=meta.get("context_engineering"),
                prior_human_rejections=list(meta.get("prior_human_rejections", [])),
                narrative=meta.get("narrative"),
                llm_fallback_used=bool(meta.get("llm_fallback_used", False)),
            )


class ApprovalExpiryService:
    """Deterministic background service that expires pending approvals without polling.

    Uses the engine's injectable `clock` so tests can advance time deterministically.
    Reconciles any already-expired pending approvals immediately on `start()`.
    """

    def __init__(self, engine: CustodianEngine, poll_interval_sec: float = 0.5):
        self.engine = engine
        self.poll_interval_sec = poll_interval_sec
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    def reconcile(self) -> list[str]:
        return self.engine.sweep_timeouts()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self.reconcile()
            self._thread = threading.Thread(
                target=self._run,
                name="custodian-approval-expiry",
                daemon=True,
            )
            self._thread.start()

    def _run(self) -> None:
        while not self._stop_event.wait(self.poll_interval_sec):
            try:
                self.engine.sweep_timeouts()
            except Exception:
                # Never kill the sweeper loop on transient errors.
                continue

    def stop(self, timeout: float = 5.0) -> None:
        with self._lock:
            self._stop_event.set()
            thread = self._thread
            self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()
