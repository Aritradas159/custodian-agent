"""SQLite write-through persistence store for Custodian incident state (Stage 3).

Keeps `CustodianEngine` as the single authoritative state machine while
persisting incident contexts, approval state, audit trails, and simulated target
state to SQLite (WAL mode, atomic transactions) on a mounted Railway Volume
(`/data/custodian_state.db`).

Never creates a second independent state machine.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from app.schemas import (
    AuditEvent,
    Evidence,
    HumanDecision,
    Incident,
    ProposedAction,
    RejectionCategory,
    RemediationOutcome,
    VerificationResult,
)

DEFAULT_STATE_DB_PATH = "./data/custodian_state.db"


class SQLiteStateStore:
    """Atomic SQLite persistence backing `CustodianEngine`."""

    def __init__(self, path: str | os.PathLike):
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=15.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pending_tokens (
                    incident_id TEXT PRIMARY KEY,
                    token TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS target_state (
                    service_id TEXT PRIMARY KEY,
                    deployed_commit TEXT NOT NULL,
                    write_count INTEGER NOT NULL,
                    history_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def save_context(self, ctx: Any, pending_token: Optional[str]) -> None:
        payload = {
            "incident": ctx.incident.model_dump(mode="json"),
            "evidence": [e.model_dump(mode="json") for e in ctx.evidence],
            "verification": ctx.verification.model_dump(mode="json") if ctx.verification else None,
            "proposed_action": ctx.proposed_action.model_dump(mode="json") if ctx.proposed_action else None,
            "token_hash": ctx.token_hash,
            "approval_issued_at": ctx.approval_issued_at.isoformat() if ctx.approval_issued_at else None,
            "approval_expires_at": ctx.approval_expires_at.isoformat() if ctx.approval_expires_at else None,
            "token_consumed": ctx.token_consumed,
            "human_decision": ctx.human_decision.value,
            "rejection_category": ctx.rejection_category.value if ctx.rejection_category else None,
            "rejection_reason": ctx.rejection_reason,
            "remediation_outcome": ctx.remediation_outcome.value,
            "remediation_executions": ctx.remediation_executions,
            "invalid_attempts_by_actor": dict(ctx.invalid_attempts_by_actor),
            "locked_until_by_actor": {k: v.isoformat() for k, v in ctx.locked_until_by_actor.items()},
            "awaiting_approval_at": ctx.awaiting_approval_at.isoformat() if ctx.awaiting_approval_at else None,
            "decision_at": ctx.decision_at.isoformat() if ctx.decision_at else None,
            "finished_at": ctx.finished_at.isoformat() if ctx.finished_at else None,
            "audit": [a.model_dump(mode="json") for a in ctx.audit],
            "stage2_meta": ctx.stage2_meta,
        }
        iid = ctx.incident.incident_id
        now_iso = ctx.audit[-1].timestamp.isoformat() if ctx.audit else ctx.incident.created_at.isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents (incident_id, payload_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                """,
                (iid, json.dumps(payload, default=str), now_iso),
            )
            if pending_token is not None and not ctx.token_consumed:
                conn.execute(
                    """
                    INSERT INTO pending_tokens (incident_id, token)
                    VALUES (?, ?)
                    ON CONFLICT(incident_id) DO UPDATE SET token = excluded.token
                    """,
                    (iid, pending_token),
                )
            else:
                conn.execute("DELETE FROM pending_tokens WHERE incident_id = ?", (iid,))
            conn.commit()

    def save_target(self, target: Any) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO target_state (service_id, deployed_commit, write_count, history_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(service_id) DO UPDATE SET
                    deployed_commit = excluded.deployed_commit,
                    write_count = excluded.write_count,
                    history_json = excluded.history_json
                """,
                (
                    target.service_id,
                    target.deployed_commit,
                    target.write_count,
                    json.dumps(target.history),
                ),
            )
            conn.commit()

    def load_all(self, ctx_cls: type) -> tuple[dict[str, Any], dict[str, str], Optional[dict[str, Any]]]:
        incidents: dict[str, Any] = {}
        pending: dict[str, str] = {}
        target_row: Optional[dict[str, Any]] = None

        def _dt(val: Optional[str]) -> Optional[datetime]:
            return datetime.fromisoformat(val) if val else None

        with self._lock, self._connect() as conn:
            for iid, raw_json in conn.execute("SELECT incident_id, payload_json FROM incidents"):
                data = json.loads(raw_json)
                ctx = ctx_cls(
                    incident=Incident.model_validate(data["incident"]),
                    evidence=[Evidence.model_validate(e) for e in data.get("evidence", [])],
                    verification=VerificationResult.model_validate(data["verification"])
                    if data.get("verification")
                    else None,
                    proposed_action=ProposedAction.model_validate(data["proposed_action"])
                    if data.get("proposed_action")
                    else None,
                    token_hash=data.get("token_hash"),
                    approval_issued_at=_dt(data.get("approval_issued_at")),
                    approval_expires_at=_dt(data.get("approval_expires_at")),
                    token_consumed=bool(data.get("token_consumed", False)),
                    human_decision=HumanDecision(data.get("human_decision", "NONE")),
                    rejection_category=RejectionCategory(data["rejection_category"])
                    if data.get("rejection_category")
                    else None,
                    rejection_reason=data.get("rejection_reason"),
                    remediation_outcome=RemediationOutcome(data.get("remediation_outcome", "NOT_EXECUTED")),
                    remediation_executions=int(data.get("remediation_executions", 0)),
                    invalid_attempts_by_actor=dict(data.get("invalid_attempts_by_actor", {})),
                    locked_until_by_actor={
                        k: datetime.fromisoformat(v)
                        for k, v in data.get("locked_until_by_actor", {}).items()
                    },
                    awaiting_approval_at=_dt(data.get("awaiting_approval_at")),
                    decision_at=_dt(data.get("decision_at")),
                    finished_at=_dt(data.get("finished_at")),
                    audit=[AuditEvent.model_validate(a) for a in data.get("audit", [])],
                    stage2_meta=dict(data.get("stage2_meta", {})),
                )
                incidents[iid] = ctx

            for iid, tok in conn.execute("SELECT incident_id, token FROM pending_tokens"):
                pending[iid] = tok

            row = conn.execute(
                "SELECT service_id, deployed_commit, write_count, history_json FROM target_state LIMIT 1"
            ).fetchone()
            if row is not None:
                target_row = {
                    "service_id": row[0],
                    "deployed_commit": row[1],
                    "write_count": row[2],
                    "history": json.loads(row[3]),
                }

        return incidents, pending, target_row

    def clear_all(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM incidents")
            conn.execute("DELETE FROM pending_tokens")
            conn.execute("DELETE FROM target_state")
            conn.commit()
