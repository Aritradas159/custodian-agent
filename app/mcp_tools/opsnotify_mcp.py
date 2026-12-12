"""Simulated OpsNotify-MCP escalation interface.

100% SIMULATED — sends zero external Slack/PagerDuty/email notifications.
Persists synthetic escalation records to a local JSON file alongside synthetic
Memory so escalation history survives reloads and can be inspected via
`GET /api/notifications`.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, field_validator

from app.schemas import SIMULATED_MCP_LABEL, ensure_utc, utcnow

DEFAULT_NOTIFICATIONS_PATH = "./data/notifications.json"
NOTIFICATIONS_KIND = "custodian-synthetic-notifications"


class EscalationTrigger(str, Enum):
    HUMAN_REJECTION = "HUMAN_REJECTION"
    APPROVAL_TIMEOUT = "APPROVAL_TIMEOUT"
    SANDBOX_FAILURE = "SANDBOX_FAILURE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    LOGS_MCP_OUTAGE = "LOGS_MCP_OUTAGE"
    SAFETY_ABORT = "SAFETY_ABORT"


class EscalationRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    notification_id: str
    incident_id: str
    trigger: EscalationTrigger
    reason: str
    timestamp: datetime
    status: str = "SIMULATED_SENT"
    interface: str = f"{SIMULATED_MCP_LABEL}: OpsNotify-MCP"

    @field_validator("timestamp")
    @classmethod
    def _utc_ts(cls, v: datetime) -> datetime:
        return ensure_utc(v)


class OpsNotifyMCP:
    """Simulated MCP Interface for operator escalation notifications."""

    label = f"{SIMULATED_MCP_LABEL}: OpsNotify-MCP"

    def __init__(self, path: Optional[str | os.PathLike] = None):
        raw = path if path is not None else os.environ.get("NOTIFICATIONS_PATH", DEFAULT_NOTIFICATIONS_PATH)
        self.path = Path(raw).expanduser().resolve()
        self._lock = threading.RLock()

    def _load_unlocked(self) -> list[EscalationRecord]:
        if not self.path.exists():
            return []
        try:
            doc = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(doc, dict) or doc.get("kind") != NOTIFICATIONS_KIND:
                return []
            return [EscalationRecord.model_validate(item) for item in doc.get("notifications", [])]
        except Exception:
            return []

    def _write_unlocked(self, records: list[EscalationRecord]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        doc: dict[str, Any] = {
            "kind": NOTIFICATIONS_KIND,
            "synthetic": True,
            "notifications": [r.model_dump(mode="json") for r in records],
        }
        payload = json.dumps(doc, indent=2, sort_keys=True, default=str)
        fd, tmp = tempfile.mkstemp(prefix=self.path.name + ".", suffix=".tmp", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def send_escalation(
        self,
        incident_id: str,
        trigger: EscalationTrigger,
        reason: str,
        timestamp: Optional[datetime] = None,
    ) -> EscalationRecord:
        with self._lock:
            ts = ensure_utc(timestamp) if timestamp is not None else utcnow()
            rec = EscalationRecord(
                notification_id=f"notif-{uuid.uuid4().hex[:12]}",
                incident_id=incident_id,
                trigger=trigger,
                reason=reason[:500],
                timestamp=ts,
                status="SIMULATED_SENT",
            )
            records = self._load_unlocked()
            records.append(rec)
            self._write_unlocked(records)
            return rec

    def list_notifications(self, incident_id: Optional[str] = None) -> list[EscalationRecord]:
        with self._lock:
            records = self._load_unlocked()
            if incident_id is not None:
                return [r for r in records if r.incident_id == incident_id]
            return records

    def reset(self) -> int:
        with self._lock:
            existing = self._load_unlocked()
            self._write_unlocked([])
            return len(existing)
