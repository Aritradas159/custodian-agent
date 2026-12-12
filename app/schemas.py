"""Pydantic schemas for Custodian (Stage 1).

All data modelled here describes a 100% SIMULATED environment.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

APPROVAL_ADAPTER_LABEL = "TrueForge-Compatible Approval Adapter (Round 1 Standalone)"
APPROVAL_ADAPTER_NOTICE = (
    "Development-only standalone approval adapter. Not genuine TrueForge Tool Approval "
    "and not production-grade identity authentication."
)
SIMULATED_MCP_LABEL = "Simulated MCP Interfaces"
ENVIRONMENT_LABEL = "100% Simulated Environment (synthetic logs, metrics, git history and memory)"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime) -> datetime:
    """Reject naive datetimes and normalize timezone-aware datetimes to UTC."""
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware; naive timestamps are rejected")
    return dt.astimezone(timezone.utc)


class IncidentState(str, Enum):
    CREATED = "CREATED"
    TRIAGING = "TRIAGING"
    VERIFYING = "VERIFYING"
    AWAITING_HUMAN_APPROVAL = "AWAITING_HUMAN_APPROVAL"
    APPROVED_EXECUTING = "APPROVED_EXECUTING"
    COMPLETED = "COMPLETED"
    REJECTED = "REJECTED"
    TIMED_OUT = "TIMED_OUT"
    ESCALATED = "ESCALATED"
    SAFETY_ABORTED = "SAFETY_ABORTED"


TERMINAL_STATES = frozenset({IncidentState.COMPLETED, IncidentState.ESCALATED, IncidentState.SAFETY_ABORTED})


class Severity(str, Enum):
    SEV1 = "SEV1"
    SEV2 = "SEV2"
    SEV3 = "SEV3"


class ActionType(str, Enum):
    ROLLBACK_DEPLOYMENT = "ROLLBACK_DEPLOYMENT"


class VerificationStatus(str, Enum):
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    NOT_RUN = "NOT_RUN"


class HumanDecision(str, Enum):
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    TIMED_OUT = "TIMED_OUT"
    NONE = "NONE"


class RejectionCategory(str, Enum):
    PEAK_TRAFFIC_WINDOW = "PEAK_TRAFFIC_WINDOW"
    PREFER_ALTERNATIVE_FIX = "PREFER_ALTERNATIVE_FIX"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    TIMEOUT_AUTO_REJECT = "TIMEOUT_AUTO_REJECT"
    SAFETY_POLICY_ABORT = "SAFETY_POLICY_ABORT"
    OTHER = "OTHER"


class RemediationOutcome(str, Enum):
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    NOT_EXECUTED = "NOT_EXECUTED"


class EvidenceSource(str, Enum):
    LOGS = "logs"
    METRICS = "metrics"
    GIT = "git"
    MEMORY = "memory"


# --------------------------------------------------------------------------
# Incident / evidence / verification
# --------------------------------------------------------------------------

class Incident(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str
    scenario_id: str
    service_id: str
    title: str
    severity: Severity = Severity.SEV2
    signature: str
    initiated_by: str = "synthetic-triage-agent"
    state: IncidentState = IncidentState.CREATED
    created_at: datetime

    @field_validator("created_at")
    @classmethod
    def _utc_created(cls, v: datetime) -> datetime:
        return ensure_utc(v)


class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    source: EvidenceSource
    interface: str = SIMULATED_MCP_LABEL
    summary: str
    data: dict[str, Any] = Field(default_factory=dict)
    collected_at: datetime

    @field_validator("collected_at")
    @classmethod
    def _utc_collected(cls, v: datetime) -> datetime:
        return ensure_utc(v)


class VerificationCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    passed: bool
    detail: str


class VerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hypothesis: str
    suspected_commit: Optional[str] = None
    rollback_target: Optional[str] = None
    status: VerificationStatus
    checks: list[VerificationCheck]
    checks_passed: int
    checks_total: int
    verified_at: datetime

    @field_validator("verified_at")
    @classmethod
    def _utc_verified(cls, v: datetime) -> datetime:
        return ensure_utc(v)


class ProposedAction(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action_type: ActionType
    target_service: str
    from_commit: str
    to_commit: str

    def canonical(self) -> str:
        return f"{self.action_type.value}:{self.target_service}:{self.from_commit}->{self.to_commit}"


# --------------------------------------------------------------------------
# Approval
# --------------------------------------------------------------------------

class ApprovalChallengeSummary(BaseModel):
    """Returned to the initiator when an incident enters AWAITING_HUMAN_APPROVAL.

    NEVER includes the raw `approval_token`. Authorized human approvers retrieve
    the challenge token through the separate authenticated approver channel.
    """

    model_config = ConfigDict(extra="forbid")

    adapter: str = APPROVAL_ADAPTER_LABEL
    adapter_notice: str = APPROVAL_ADAPTER_NOTICE
    incident_id: str
    proposed_action: ProposedAction
    target_service: str
    issued_at: datetime
    expires_at: datetime
    timeout_sec: int

    @field_validator("issued_at", "expires_at")
    @classmethod
    def _utc_times(cls, v: datetime) -> datetime:
        return ensure_utc(v)


class ApprovalRequest(BaseModel):
    """Delivered ONLY to an authenticated human approver (never to the initiator).

    The backend retains only the SHA-256 hash of `approval_token` for validation.
    """

    model_config = ConfigDict(extra="forbid")

    adapter: str = APPROVAL_ADAPTER_LABEL
    adapter_notice: str = APPROVAL_ADAPTER_NOTICE
    incident_id: str
    proposed_action: ProposedAction
    target_service: str
    approval_token: str
    issued_at: datetime
    expires_at: datetime
    timeout_sec: int

    @field_validator("issued_at", "expires_at")
    @classmethod
    def _utc_times(cls, v: datetime) -> datetime:
        return ensure_utc(v)


class ApprovalSubmission(BaseModel):
    """What an authenticated human approver submits to approve/reject."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    proposed_action: ProposedAction
    target_service: str
    approval_token: str
    approver: Optional[str] = None


class RejectionSubmission(ApprovalSubmission):
    category: RejectionCategory = RejectionCategory.OTHER
    reason: str = Field(min_length=3, max_length=300)


# --------------------------------------------------------------------------
# Audit / timing / report
# --------------------------------------------------------------------------

class AuditEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str
    incident_id: str
    timestamp: datetime
    event_type: str
    from_state: Optional[IncidentState] = None
    to_state: Optional[IncidentState] = None
    actor: str = "custodian-backend"
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def _utc_ts(cls, v: datetime) -> datetime:
        return ensure_utc(v)


class Timings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    created_at: datetime
    awaiting_approval_at: Optional[datetime] = None
    decision_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    investigation_duration_sec: Optional[float] = None
    approval_wait_sec: Optional[float] = None
    execution_duration_sec: Optional[float] = None
    total_elapsed_sec: Optional[float] = None

    @field_validator("created_at", "awaiting_approval_at", "decision_at", "finished_at")
    @classmethod
    def _utc_opt(cls, v: Optional[datetime]) -> Optional[datetime]:
        return ensure_utc(v) if v is not None else None


class FinalReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    environment: str = ENVIRONMENT_LABEL
    approval_adapter: str = APPROVAL_ADAPTER_LABEL
    evidence_interfaces: str = SIMULATED_MCP_LABEL
    incident: Incident
    final_state: IncidentState
    evidence: list[Evidence]
    verification: Optional[VerificationResult] = None
    proposed_action: Optional[ProposedAction] = None
    human_decision: HumanDecision
    rejection_category: Optional[RejectionCategory] = None
    rejection_reason: Optional[str] = None
    remediation_outcome: RemediationOutcome
    timings: Timings
    audit_trail: list[AuditEvent]
    # Stage 2 structured report fields (populated automatically with safe defaults)
    confirmed_facts: list[str] = Field(default_factory=list)
    hypotheses: list[dict[str, Any]] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    confidence_level: str = "NONE"
    verification_result: Optional[dict[str, Any]] = None
    actions_performed: list[str] = Field(default_factory=list)
    actions_not_performed: list[str] = Field(default_factory=list)
    context_engineering: Optional[dict[str, Any]] = None
    prior_human_rejections: list[dict[str, Any]] = Field(default_factory=list)
    narrative: Optional[str] = None
    llm_fallback_used: bool = False


# --------------------------------------------------------------------------
# Memory & strict sensitive-content validation
# --------------------------------------------------------------------------

# Known non-person capitalized domain terms allowed in two-word capitalized phrases.
_ALLOWED_PROPER_TERMS = frozenset({
    "Commit", "Rollback", "Custodian", "TrueForge", "Stage", "Round",
    "Memory", "Synthetic", "Incident", "Service", "TypeError", "ValueError",
    "RuntimeError", "UpstreamTimeout", "Checkout", "Orders", "Legacy",
    "Feature", "Traffic", "Window", "Peak", "Deployment", "Target",
    "Approval", "Standalone", "Adapter", "Verification", "Hypothesis",
    "Safety", "Policy", "Error", "Spike", "Escalated", "Approved", "Rejected",
})

_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("ipv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("ipv6", re.compile(r"(?i)(?:\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b|\b(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{0,4}\b|::1\b)")),
    ("phone_intl_or_local", re.compile(r"(?<![0-9A-Za-z])(?:\+\d{1,3}[\s.-]?(?:\d{4,6}[\s.-]?\d{4,6}|\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4})|\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}|\d{10})(?![0-9A-Za-z])")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?")),
    ("bearer_or_basic_auth", re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._+/=-]{8,}")),
    ("auth_header", re.compile(r"(?i)\bauthorization\s*[:=]")),
    ("credential_kv", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\b(?:\s*[:=]|\s+(?:is|was|equals)\s+\S+)")),
]

_RAW_LOG_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("raw_json_payload", re.compile(r"\{[^{}]*:[^{}]*\}")),
    ("raw_log_line", re.compile(r"(?i)(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|\b(?:ERROR|WARN|INFO|DEBUG|FATAL)\b\s+[a-z0-9-]+\s+(?:GET|POST|PUT|DELETE|PATCH)\s+/|\bTraceback \(most recent call last\))")),
]

_NAME_PAIR_RE = re.compile(r"\b([A-Z][a-z]{1,20})\s+([A-Z][a-z]{1,20})\b")


def detect_pii(text: str) -> Optional[str]:
    """Return matched PII/credential category name, or None."""
    for label, pattern in _PII_PATTERNS:
        if pattern.search(text):
            return label
    for match in _NAME_PAIR_RE.finditer(text):
        first, second = match.group(1), match.group(2)
        if first not in _ALLOWED_PROPER_TERMS and second not in _ALLOWED_PROPER_TERMS:
            return "identifiable_personal_name"
    return None


def detect_sensitive_content(text: str) -> Optional[str]:
    """Return matched PII, credential, or raw-log category name, or None if clean."""
    if "\n" in text or "\r" in text:
        return "newline_or_multiline_payload"
    pii_hit = detect_pii(text)
    if pii_hit is not None:
        return pii_hit
    for label, pattern in _RAW_LOG_PATTERNS:
        if pattern.search(text):
            return label
    return None


def contains_pii(text: str) -> bool:
    return detect_pii(text) is not None


def sanitize_rejection_reason(raw: str) -> str:
    """Normalize safe whitespace/newlines in a human rejection reason and validate.

    Raises ValueError if the text is empty/too short, contains control characters,
    or contains sensitive content / raw log payloads.
    """
    if not isinstance(raw, str):
        raise ValueError("rejection reason must be a string")
    if any(ord(ch) < 32 and ch not in ("\n", "\r", "\t") for ch in raw):
        raise ValueError("rejection reason contains disallowed control characters")
    normalized = re.sub(r"[\r\n\t]+", " ", raw).strip()
    normalized = re.sub(r" {2,}", " ", normalized)
    if len(normalized) < 3:
        raise ValueError("rejection reason must be at least 3 characters after normalization")
    if len(normalized) > 300:
        raise ValueError("rejection reason must be at most 300 characters")
    hit = detect_sensitive_content(normalized)
    if hit is not None:
        raise ValueError(f"rejection reason rejected by memory safety policy ({hit})")
    return normalized


class MemoryRecoveryInfo(BaseModel):
    """Safe, path-free summary of a corrupted Memory recovery event."""

    model_config = ConfigDict(extra="forbid")

    quarantined_filename: str
    reason: str
    recovered_count: int
    discarded_count: int
    timestamp_utc: datetime

    @field_validator("timestamp_utc")
    @classmethod
    def _utc_ts(cls, v: datetime) -> datetime:
        return ensure_utc(v)


class MemoryRecord(BaseModel):
    """The ONLY shape persisted to synthetic Memory.

    Strict allowlist (`extra="forbid"`):
      - incident_id
      - incident_signature
      - service_id
      - hypothesis (approved deterministic root-cause summary; never raw LLM output)
      - verification_status
      - human_decision
      - rejection_category
      - rejection_reason (bounded, sanitized explanation)
      - remediation_outcome
      - timestamp_utc (timezone-aware UTC)
    """

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(pattern=r"^INC-[A-Za-z0-9-]{4,40}$")
    incident_signature: str = Field(pattern=r"^sig-[0-9a-f]{16}$")
    service_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    hypothesis: str = Field(max_length=500)
    verification_status: VerificationStatus
    human_decision: HumanDecision
    rejection_category: Optional[RejectionCategory] = None
    rejection_reason: Optional[str] = Field(default=None, max_length=300)
    remediation_outcome: RemediationOutcome
    timestamp_utc: datetime

    @field_validator("hypothesis", "rejection_reason")
    @classmethod
    def _no_pii_or_raw_logs(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        hit = detect_sensitive_content(v)
        if hit is not None:
            raise ValueError(f"memory text rejected by safety policy ({hit})")
        return v

    @field_validator("timestamp_utc")
    @classmethod
    def _must_be_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None or v.utcoffset() != timedelta(0):
            raise ValueError("timestamp_utc must be timezone-aware UTC")
        return v

    def dedupe_key(self) -> str:
        return f"{self.incident_id}|{self.incident_signature}"
