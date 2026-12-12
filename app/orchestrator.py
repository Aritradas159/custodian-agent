"""7-step Custodian Triage & Remediation Orchestrator (Stage 2).

Runs cleanly on top of the Stage 1 deterministic `CustodianEngine`.
All tool calls pass through `ToolGuard`. All safety decisions, state
transitions, and approval boundaries remain 100% deterministic backend code.
"""

from __future__ import annotations

import threading
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict

from app.llm_client import BoundedLLMClient
from app.mcp_tools.opsnotify_mcp import EscalationTrigger, OpsNotifyMCP
from app.schemas import (
    ApprovalChallengeSummary,
    Evidence,
    EvidenceSource,
    Incident,
    IncidentState,
    VerificationCheck,
    VerificationResult,
    VerificationStatus,
)
from app.state_machine import CustodianEngine, CustodianError
from app.subagents.forensics import ForensicsInput, ForensicsOutput, ForensicsSubAgent
from app.subagents.telemetry import TelemetryInput, TelemetryOutput, TelemetrySubAgent
from app.subagents.verifier import (
    VerificationSubAgent,
    VerificationSubAgentInput,
    VerificationSubAgentOutput,
)
from app.tool_guard import ToolGuard
from synthetic_data import scenario_checkout_5xx as scenario


class TriageConflictError(CustodianError):
    http_status = 409
    code = "triage_already_running"


class TriageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str = scenario.SCENARIO_ID
    simulate_logs_503: bool = False
    simulate_metrics_outage: bool = False
    simulate_sandbox_failure: bool = False
    simulate_llm_error: bool = False


class TriageResponse(BaseModel):
    """Returned by `POST /api/triage`. NEVER includes raw `approval_token`."""

    model_config = ConfigDict(extra="forbid")

    incident: Incident
    approval_challenge: Optional[ApprovalChallengeSummary] = None
    telemetry: TelemetryOutput
    forensics: Optional[ForensicsOutput] = None
    verification: Optional[VerificationSubAgentOutput] = None
    narrative: str
    llm_fallback_used: bool = False


class CustodianOrchestrator:
    """Sequential 7-step workflow orchestrator wired onto Stage 1 `CustodianEngine`."""

    def __init__(
        self,
        engine: CustodianEngine,
        notifier: Optional[OpsNotifyMCP] = None,
        llm_client: Optional[BoundedLLMClient] = None,
    ):
        self.engine = engine
        self.notifier = notifier or engine.notifier or OpsNotifyMCP()
        if self.engine.notifier is None:
            self.engine.notifier = self.notifier
        self.llm_client = llm_client or BoundedLLMClient()
        self._triage_mutex = threading.Lock()

        def _audit_hook(incident_id: str, event_type: str, actor: str, details: dict[str, Any]) -> None:
            self.engine.record_audit_event(incident_id, event_type, actor=actor, details=details)

        self.tool_guard = ToolGuard(audit_hook=_audit_hook)
        self.telemetry_agent = TelemetrySubAgent(
            logs_mcp=self.engine.env.logs,
            metrics_mcp=self.engine.env.metrics,
            tool_guard=self.tool_guard,
            audit_cb=_audit_hook,
        )
        self.forensics_agent = ForensicsSubAgent(
            git_mcp=self.engine.env.git,
            memory_store=self.engine.memory,
            tool_guard=self.tool_guard,
            audit_cb=_audit_hook,
        )
        self.verifier_agent = VerificationSubAgent(
            git_mcp=self.engine.env.git,
            tool_guard=self.tool_guard,
            audit_cb=_audit_hook,
        )

    def _send_escalation(self, incident_id: str, trigger: EscalationTrigger, reason: str) -> None:
        rec = self.tool_guard.execute(
            "send_simulated_opsnotify",
            lambda: self.notifier.send_escalation(
                incident_id=incident_id,
                trigger=trigger,
                reason=reason,
                timestamp=self.engine._now(),
            ),
            incident_id=incident_id,
            actor="orchestrator",
            arguments={"incident_id": incident_id, "trigger": trigger.value},
        )
        self.engine.record_audit_event(
            incident_id,
            "OPSNOTIFY_ESCALATED",
            actor="orchestrator",
            details={"notification_id": rec.notification_id, "trigger": trigger.value, "status": rec.status},
        )

    def run_triage(
        self,
        req: TriageRequest,
        initiated_by: str = "synthetic-triage-agent",
    ) -> TriageResponse:
        # Step 1: Prevent duplicate concurrent triage execution.
        if not self._triage_mutex.acquire(blocking=False):
            raise TriageConflictError("another triage run is already executing")
        try:
            return self._execute_pipeline(req, initiated_by=initiated_by)
        finally:
            self._triage_mutex.release()

    def _execute_pipeline(self, req: TriageRequest, initiated_by: str) -> TriageResponse:
        # Step 1: Trigger -> create incident ID & initialize state machine.
        incident = self.engine.create_incident(req.scenario_id, initiated_by=initiated_by)
        iid = incident.incident_id
        self.engine.begin_triage(iid)

        actions_performed: list[str] = [
            f"Created incident {iid} for {incident.service_id}",
            "Executed Telemetry Sub-Agent (log-anomaly-extractor)",
        ]
        actions_not_performed: list[str] = []

        # Step 2: Telemetry Sub-Agent (logs + metrics + Context Engineering).
        telemetry = self.telemetry_agent.run(
            TelemetryInput(
                incident_id=iid,
                service_id=incident.service_id,
                endpoint=scenario.FAILING_ENDPOINT,
                simulate_logs_503=req.simulate_logs_503,
                simulate_metrics_outage=req.simulate_metrics_outage,
            )
        )

        # Notify OpsNotify-MCP if Logs-MCP suffered an outage.
        if not telemetry.logs_available and telemetry.metrics_available:
            self._send_escalation(
                iid,
                EscalationTrigger.LOGS_MCP_OUTAGE,
                "Logs-MCP returned 503 after 2 retries; continuing with PARTIAL telemetry evidence.",
            )

        # Record telemetry evidence in Stage 1 context.
        now = self.engine._now()
        evidence: list[Evidence] = []
        if telemetry.anomaly_summary is not None:
            evidence.append(
                Evidence(
                    evidence_id="ev-logs",
                    source=EvidenceSource.LOGS,
                    interface=self.engine.env.logs.label,
                    collected_at=now,
                    summary=f"{telemetry.anomaly_summary['endpoint_5xx_count']} 5xx on {scenario.FAILING_ENDPOINT}",
                    data=telemetry.anomaly_summary,
                )
            )
        if telemetry.metrics_summary is not None:
            evidence.append(
                Evidence(
                    evidence_id="ev-metrics",
                    source=EvidenceSource.METRICS,
                    interface=self.engine.env.metrics.label,
                    collected_at=now,
                    summary="orders error ratio before/after deploy",
                    data=telemetry.metrics_summary,
                )
            )
        self.engine.set_evidence(iid, evidence)

        # Double telemetry outage -> SAFETY_ABORTED + OpsNotify-MCP.
        if telemetry.should_abort:
            det_narrative = (
                f"Triage aborted for {iid}: both Logs-MCP and Metrics-MCP are unavailable. "
                "No remediation proposed."
            )
            nar = self.llm_client.enrich_narrative(det_narrative, simulate_llm_error=req.simulate_llm_error)
            if nar.llm_fallback_used:
                self.engine.record_audit_event(
                    iid,
                    "LLM_FALLBACK_USED",
                    actor="orchestrator",
                    details={"llm_fallback_used": True, "reason": nar.fallback_reason},
                )
            self.engine.set_stage2_meta(
                iid,
                confirmed_facts=telemetry.confirmed_facts,
                hypotheses=[],
                missing_evidence=telemetry.missing_evidence,
                confidence_level="NONE",
                verification_result=None,
                actions_performed=actions_performed,
                actions_not_performed=[
                    "Skipped Forensics and Verification due to dual telemetry outage",
                    "Did NOT request human approval or execute remediation",
                ],
                context_engineering=None,
                prior_human_rejections=[],
                narrative=nar.narrative,
                llm_fallback_used=nar.llm_fallback_used,
            )
            self.engine.safety_abort(iid, "insufficient telemetry evidence: both Logs-MCP and Metrics-MCP unavailable")
            self._send_escalation(
                iid,
                EscalationTrigger.INSUFFICIENT_EVIDENCE,
                "Both Logs-MCP and Metrics-MCP failed; aborted safely without requesting remediation.",
            )
            return TriageResponse(
                incident=self.engine.get_incident(iid),
                approval_challenge=None,
                telemetry=telemetry,
                forensics=None,
                verification=None,
                narrative=nar.narrative,
                llm_fallback_used=nar.llm_fallback_used,
            )

        # Step 3: Forensics Sub-Agent (commit diff + synthetic Memory lookup).
        actions_performed.append("Executed Forensics Sub-Agent (commit-blast-correlator)")
        forensics = self.forensics_agent.run(
            ForensicsInput(
                incident_id=iid,
                incident_signature=incident.signature,
                service_id=incident.service_id,
                telemetry=telemetry,
            )
        )
        evidence.append(
            Evidence(
                evidence_id="ev-git",
                source=EvidenceSource.GIT,
                interface=self.engine.env.git.label,
                collected_at=self.engine._now(),
                summary=f"HEAD {forensics.suspected_commit}; rollback target {forensics.rollback_target}",
                data={
                    "head": forensics.suspected_commit,
                    "rollback_target": forensics.rollback_target,
                    "head_commit": forensics.commit_metadata,
                    "head_diff": forensics.commit_diff,
                },
            )
        )
        evidence.append(
            Evidence(
                evidence_id="ev-memory",
                source=EvidenceSource.MEMORY,
                interface="Synthetic Memory",
                collected_at=self.engine._now(),
                summary=f"{forensics.prior_memory_count} prior synthetic incident(s); "
                f"{len(forensics.prior_human_rejections)} prior human rejection(s)",
                data={"prior_human_rejections": [r.model_dump(mode="json") for r in forensics.prior_human_rejections]},
            )
        )
        self.engine.set_evidence(iid, evidence)

        # Step 4: Verification Sub-Agent (allowlisted isolated subprocess).
        self.engine.begin_verifying(iid)
        actions_performed.append("Executed Verification Sub-Agent (sandbox-rollback-verifier)")
        verif_out = self.verifier_agent.run(
            VerificationSubAgentInput(
                incident_id=iid,
                suspected_commit=forensics.suspected_commit,
                rollback_target=forensics.rollback_target,
                simulate_sandbox_failure=req.simulate_sandbox_failure,
            )
        )

        # Map VerificationSubAgentOutput into Stage 1 VerificationResult.
        checks = [
            VerificationCheck(
                name="isolated_bug_reproduction",
                passed=verif_out.reproduction_passed,
                detail=f"command={verif_out.command_id} exit={verif_out.exit_code}",
            ),
            VerificationCheck(
                name="isolated_rollback_validation",
                passed=verif_out.rollback_passed,
                detail=f"isolation={verif_out.isolation_label}",
            ),
        ]
        passed_count = sum(c.passed for c in checks)
        v_status = VerificationStatus.VERIFIED if verif_out.verification_status == "PASSED" else VerificationStatus.UNVERIFIED
        top_hyp = forensics.hypotheses[0].description if forensics.hypotheses else "no hypothesis"
        self.engine.set_verification(
            iid,
            VerificationResult(
                hypothesis=top_hyp[:500],
                suspected_commit=forensics.suspected_commit,
                rollback_target=forensics.rollback_target,
                status=v_status,
                checks=checks,
                checks_passed=passed_count,
                checks_total=len(checks),
                verified_at=self.engine._now(),
            ),
        )

        confirmed_facts = list(telemetry.confirmed_facts) + list(forensics.confirmed_facts)
        if verif_out.verification_status == "PASSED":
            confirmed_facts.append(
                f"Allowlisted isolated subprocess verifier reproduced TypeError on {forensics.suspected_commit} "
                f"and validated rollback {forensics.rollback_target} in {verif_out.duration_ms}ms."
            )

        det_narrative = (
            f"Incident {iid} on {incident.service_id}: {top_hyp} "
            f"Evidence completeness={telemetry.evidence_completeness}, "
            f"confidence={telemetry.confidence_level}, "
            f"verification={verif_out.verification_status}."
        )
        nar = self.llm_client.enrich_narrative(det_narrative, simulate_llm_error=req.simulate_llm_error)
        if nar.llm_fallback_used:
            self.engine.record_audit_event(
                iid,
                "LLM_FALLBACK_USED",
                actor="orchestrator",
                details={"llm_fallback_used": True, "reason": nar.fallback_reason},
            )

        self.engine.set_stage2_meta(
            iid,
            confirmed_facts=confirmed_facts,
            hypotheses=[h.model_dump(mode="json") for h in forensics.hypotheses],
            missing_evidence=telemetry.missing_evidence,
            confidence_level=telemetry.confidence_level,
            verification_result=verif_out.model_dump(mode="json"),
            actions_performed=actions_performed,
            actions_not_performed=actions_not_performed,
            context_engineering=telemetry.context_engineering.model_dump(mode="json")
            if telemetry.context_engineering
            else None,
            prior_human_rejections=[r.model_dump(mode="json") for r in forensics.prior_human_rejections],
            narrative=nar.narrative,
            llm_fallback_used=nar.llm_fallback_used,
        )

        # Sandbox failure -> SAFETY_ABORTED + OpsNotify-MCP; NEVER enter AWAITING_HUMAN_APPROVAL.
        if verif_out.verification_status != "PASSED":
            self.engine.safety_abort(iid, f"sandbox verification failed (exit_code={verif_out.exit_code})")
            self._send_escalation(
                iid,
                EscalationTrigger.SANDBOX_FAILURE,
                f"Verification failed ({verif_out.stderr or 'non-zero exit'}); aborted before human approval.",
            )
            return TriageResponse(
                incident=self.engine.get_incident(iid),
                approval_challenge=None,
                telemetry=telemetry,
                forensics=forensics,
                verification=verif_out,
                narrative=nar.narrative,
                llm_fallback_used=nar.llm_fallback_used,
            )

        # Step 5: COMPULSORY HUMAN APPROVAL GATE — HARD-PAUSE. Zero remediation runs here.
        challenge = self.tool_guard.execute(
            "request_human_approval",
            lambda: self.engine.request_approval(iid),
            incident_id=iid,
            actor="orchestrator",
            arguments={"incident_id": iid},
        )
        return TriageResponse(
            incident=self.engine.get_incident(iid),
            approval_challenge=challenge,
            telemetry=telemetry,
            forensics=forensics,
            verification=verif_out,
            narrative=nar.narrative,
            llm_fallback_used=nar.llm_fallback_used,
        )
