"""Sub-Agent 2: Forensics (`app/subagents/forensics.py`).

Queries `GitHub-MCP` and `memory_store.py` via `ToolGuard`, correlates the
telemetry anomaly with culprit commit `a9f3c2d`, surfaces any prior human
rejection reasons from synthetic Memory, and emits ranked hypotheses with
supporting and contradicting evidence.
"""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.memory_store import MemoryStore
from app.schemas import HumanDecision, MemoryRecord
from app.simulated_mcp import SimulatedGitMCP
from app.subagents import AuditCallback, SkillMetadata, load_skill_metadata
from app.subagents.telemetry import TelemetryOutput
from app.tool_guard import ToolGuard

SKILL_NAME = "commit-blast-correlator"
ACTOR_NAME = "subagent:forensics"


class ForensicsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str
    incident_signature: str
    service_id: str
    telemetry: TelemetryOutput


class RankedHypothesis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rank: int
    description: str
    supporting_evidence: list[str] = Field(default_factory=list)
    contradicting_evidence: list[str] = Field(default_factory=list)
    confidence_classification: str  # "HIGH" | "MEDIUM" | "LOW"
    related_commit: Optional[str] = None
    memory_references: list[str] = Field(default_factory=list)


class PriorRejectionNotice(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str
    rejection_category: Optional[str] = None
    rejection_reason: str
    timestamp_utc: str


class ForensicsOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill: SkillMetadata
    suspected_commit: str
    rollback_target: str
    commit_metadata: dict[str, Any]
    commit_diff: Optional[str] = None
    prior_memory_count: int = 0
    prior_human_rejections: list[PriorRejectionNotice] = Field(default_factory=list)
    hypotheses: list[RankedHypothesis] = Field(default_factory=list)
    confirmed_facts: list[str] = Field(default_factory=list)


class ForensicsSubAgent:
    def __init__(
        self,
        git_mcp: SimulatedGitMCP,
        memory_store: MemoryStore,
        tool_guard: ToolGuard,
        audit_cb: Optional[AuditCallback] = None,
    ):
        self.git_mcp = git_mcp
        self.memory_store = memory_store
        self.tool_guard = tool_guard
        self._audit_cb = audit_cb

    def _audit(self, incident_id: str, event_type: str, details: dict[str, Any]) -> None:
        if self._audit_cb is not None:
            self._audit_cb(incident_id, event_type, ACTOR_NAME, details)

    def _read_git(self, incident_id: str) -> dict[str, Any]:
        def _fetch():
            head = self.git_mcp.head
            rollback = self.git_mcp.rollback_target
            return {
                "head": head,
                "rollback_target": rollback,
                "deployments": self.git_mcp.deployments(),
                "head_commit": self.git_mcp.commit(head),
                "head_diff": self.git_mcp.diff(head),
            }

        return self.tool_guard.execute(
            "read_simulated_commits",
            _fetch,
            incident_id=incident_id,
            actor=ACTOR_NAME,
        )

    def _read_memory(self, incident_id: str, signature: str) -> list[MemoryRecord]:
        try:
            records = self.tool_guard.execute(
                "read_synthetic_memory",
                self.memory_store.find_by_signature,
                incident_id=incident_id,
                actor=ACTOR_NAME,
                signature=signature,
            )
            if self.memory_store.last_recovery_info is not None:
                info = self.memory_store.last_recovery_info
                self._audit(
                    incident_id,
                    "MEMORY_RECOVERED",
                    {
                        "quarantined_filename": info.quarantined_filename,
                        "reason": info.reason,
                        "recovered_count": info.recovered_count,
                        "discarded_count": info.discarded_count,
                    },
                )
            return records
        except Exception as exc:
            self._audit(incident_id, "MEMORY_LOAD_FAILED", {"error": type(exc).__name__})
            return []

    def run(self, inp: ForensicsInput) -> ForensicsOutput:
        skill = load_skill_metadata(SKILL_NAME)
        self._audit(
            inp.incident_id,
            "SKILL_LOADED",
            {"skill_name": skill.name, "skill_version": skill.version, "skill_file": skill.skill_file},
        )

        git_data = self._read_git(inp.incident_id)
        prior_records = self._read_memory(inp.incident_id, inp.incident_signature)

        head = git_data["head"]
        rollback = git_data["rollback_target"]
        head_commit = git_data["head_commit"]
        head_diff = git_data["head_diff"] or ""
        deployments = git_data["deployments"]
        head_deploy = next((d for d in deployments if d["commit"] == head), None)

        supporting: list[str] = []
        contradicting: list[str] = []
        memory_refs: list[str] = []
        prior_rejections: list[PriorRejectionNotice] = []
        facts: list[str] = [
            f"Simulated GitHub-MCP HEAD is {head} ('{head_commit['message']}'), changing {head_commit['files_changed']}.",
            f"Recorded previous deployment / rollback target is {rollback}.",
        ]

        if "tier_rate" in head_diff:
            supporting.append(
                f"Diff for commit {head} replaces `coupon.get(\"rate\", 0.0)` with `coupon.get(\"tier_rate\")` "
                "in checkout/pricing.py (apply_discount), which returns None for legacy coupons."
            )

        anom = inp.telemetry.anomaly_summary
        if anom is not None:
            if anom.get("commits_seen_in_errors") == [head]:
                supporting.append(f"All 500 errors in synthetic logs occurred exclusively on commit {head}.")
            stack_files = {f["file"] for f in anom.get("dominant_stack", [])}
            overlap = sorted(stack_files & set(head_commit["files_changed"]))
            if overlap:
                supporting.append(f"Stack trace file(s) {overlap} match files changed in commit {head}.")
            if anom.get("dominant_error_type") == "TypeError":
                supporting.append(
                    f"Dominant error is TypeError ({anom.get('dominant_error_message')}), "
                    "matching `1 - None` in apply_discount."
                )
            if anom.get("error_types", {}).get("UpstreamTimeout", 0) > 0:
                contradicting.append(
                    f"Minor background noise present: {anom['error_types']['UpstreamTimeout']} "
                    "UpstreamTimeout 503 log(s) unrelated to pricing."
                )
        else:
            contradicting.append(
                "Logs-MCP unavailable; stack trace and per-commit log attribution could not be confirmed."
            )

        met = inp.telemetry.metrics_summary
        if met is not None and head_deploy is not None:
            deploy_min = head_deploy["deployed_at"].replace("+00:00", "Z")
            spike_min = met.get("first_spike_minute")
            if spike_min and spike_min >= deploy_min:
                supporting.append(
                    f"Error spike began at {spike_min}, immediately following deploy of {head} at {deploy_min}."
                )
        elif met is None:
            contradicting.append("Metrics-MCP unavailable; pre/post-deploy error ratio shift could not be confirmed.")

        # Treat Memory strictly as supporting context, never unquestioned truth.
        for rec in prior_records:
            ref = (
                f"{rec.incident_id}: decision={rec.human_decision.value}, "
                f"outcome={rec.remediation_outcome.value}"
            )
            if rec.human_decision == HumanDecision.REJECTED and rec.rejection_reason:
                ref += f", rejection_reason='{rec.rejection_reason}'"
                prior_rejections.append(
                    PriorRejectionNotice(
                        incident_id=rec.incident_id,
                        rejection_category=rec.rejection_category.value if rec.rejection_category else None,
                        rejection_reason=rec.rejection_reason,
                        timestamp_utc=rec.timestamp_utc.isoformat(),
                    )
                )
                contradicting.append(
                    f"Prior human operator rejected rollback on {rec.incident_id}: \"{rec.rejection_reason}\" "
                    "(Memory is supporting context only; re-verify before acting)."
                )
            memory_refs.append(ref)

        primary_confidence = "HIGH" if inp.telemetry.evidence_completeness == "COMPLETE" else "MEDIUM"
        hypotheses = [
            RankedHypothesis(
                rank=1,
                description=(
                    f"Commit {head} ({head_commit['message']}) introduced a TypeError in "
                    f"checkout/pricing.py:apply_discount by reading `tier_rate` without a fallback "
                    f"for legacy coupons, causing /api/v1/orders 500 errors on {inp.service_id}. "
                    f"Rolling back to {rollback} restores clean coupon handling."
                ),
                supporting_evidence=supporting,
                contradicting_evidence=contradicting,
                confidence_classification=primary_confidence,
                related_commit=head,
                memory_references=memory_refs,
            ),
            RankedHypothesis(
                rank=2,
                description="Transient upstream inventory-svc timeouts causing intermittent 503 responses.",
                supporting_evidence=["Occasional 503 UpstreamTimeout entries exist in synthetic logs."],
                contradicting_evidence=[
                    "UpstreamTimeout accounts for <1% of errors and does not explain the post-deploy 500 TypeError surge."
                ],
                confidence_classification="LOW",
                related_commit=None,
                memory_references=[],
            ),
        ]

        output = ForensicsOutput(
            skill=skill,
            suspected_commit=head,
            rollback_target=rollback,
            commit_metadata=head_commit,
            commit_diff=head_diff,
            prior_memory_count=len(prior_records),
            prior_human_rejections=prior_rejections,
            hypotheses=hypotheses,
            confirmed_facts=facts,
        )
        self._audit(
            inp.incident_id,
            "FORENSICS_COMPLETED",
            {
                "suspected_commit": head,
                "rollback_target": rollback,
                "prior_memory_count": len(prior_records),
                "prior_rejections_surfaced": len(prior_rejections),
                "top_confidence": primary_confidence,
            },
        )
        return output
