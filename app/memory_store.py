"""Synthetic incident Memory store.

Path resolution:
    MEMORY_PATH env var, default `./data/memory.json`.
    On Railway, mount a Volume at `/data` and set `MEMORY_PATH=/data/memory.json`.

What is stored (and nothing else — see `schemas.MemoryRecord`, `extra="forbid"`):
    synthetic incident signature, incident id, service id, approved hypothesis,
    verification status, human decision, rejection category, sanitized rejection
    reason, remediation outcome, UTC timestamp. Never raw logs. Never PII.

Guarantees:
    * Atomic writes: temp file in the same directory + fsync + `os.replace`.
    * Cross-process file locking (O_CREAT|O_EXCL) with nonce ownership check and
      safe stale-lock recovery (`stale_after < timeout`).
    * Schema validation on every read and write.
    * Recoverable corruption handling:
      - Partially corrupted Custodian files are quarantined and every valid
        record is salvaged into a fresh Memory file.
      - Fully corrupted files are quarantined and replaced with an empty store.
      - Structured recovery info is retained (without exposing host paths).
    * Duplicate-entry protection keyed on (incident_id, incident_signature).
    * Safe reset: refuses foreign JSON files (including BOM-prefixed JSON),
      preserves a backup of corrupted files before clearing, and only clears
      synthetic Memory.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from pydantic import ValidationError

from app.schemas import MemoryRecord, MemoryRecoveryInfo

DEFAULT_MEMORY_PATH = "./data/memory.json"
RAILWAY_MEMORY_PATH = "/data/memory.json"  # documented for Railway Volume mounts
SCHEMA_VERSION = 1
DOCUMENT_KIND = "custodian-synthetic-memory"
DEFAULT_LOCK_TIMEOUT_SEC = 15.0
DEFAULT_STALE_LOCK_SEC = 5.0


class MemoryStoreError(RuntimeError):
    pass


class UnsafeResetError(MemoryStoreError):
    pass


def resolve_memory_path(path: Optional[str | os.PathLike] = None) -> Path:
    raw = path if path is not None else os.environ.get("MEMORY_PATH", DEFAULT_MEMORY_PATH)
    return Path(raw).expanduser().resolve()


class _FileLock:
    """Cross-process exclusive lock file with nonce ownership and stale-lock recovery."""

    def __init__(
        self,
        target: Path,
        timeout: float = DEFAULT_LOCK_TIMEOUT_SEC,
        stale_after: float = DEFAULT_STALE_LOCK_SEC,
    ):
        self.lock_path = target.with_name(target.name + ".lock")
        self.timeout = timeout
        self.stale_after = stale_after
        self._nonce = f"{os.getpid()}:{uuid.uuid4().hex}"
        self._acquired = False

    def _try_steal_stale(self) -> None:
        try:
            age = time.time() - self.lock_path.stat().st_mtime
        except FileNotFoundError:
            return
        if age <= self.stale_after:
            return
        # Atomically rename before unlinking so two waiters cannot delete a
        # freshly acquired lock created by a third process.
        stale_tmp = self.lock_path.with_name(f"{self.lock_path.name}.stale-{uuid.uuid4().hex[:8]}")
        try:
            os.replace(self.lock_path, stale_tmp)
            stale_tmp.unlink(missing_ok=True)
        except OSError:
            try:
                stale_tmp.unlink(missing_ok=True)
            except OSError:
                pass

    def __enter__(self) -> "_FileLock":
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                try:
                    os.write(fd, self._nonce.encode("utf-8"))
                finally:
                    os.close(fd)
                self._acquired = True
                return self
            except FileExistsError:
                self._try_steal_stale()
                if time.monotonic() > deadline:
                    raise MemoryStoreError("timed out acquiring memory lock")
                time.sleep(0.02)

    def __exit__(self, *exc: Any) -> None:
        if not self._acquired:
            return
        self._acquired = False
        try:
            current = self.lock_path.read_text(encoding="utf-8")
            if current == self._nonce:
                self.lock_path.unlink(missing_ok=True)
        except OSError:
            pass


class MemoryStore:
    def __init__(
        self,
        path: Optional[str | os.PathLike] = None,
        lock_timeout_sec: float = DEFAULT_LOCK_TIMEOUT_SEC,
        stale_lock_sec: float = DEFAULT_STALE_LOCK_SEC,
    ):
        self.path = resolve_memory_path(path)
        self._lock_timeout_sec = lock_timeout_sec
        self._stale_lock_sec = stale_lock_sec
        self._lock = threading.RLock()
        self.last_recovery: Optional[str] = None
        self.last_recovery_info: Optional[MemoryRecoveryInfo] = None

    def _file_lock(self) -> _FileLock:
        return _FileLock(
            self.path,
            timeout=self._lock_timeout_sec,
            stale_after=self._stale_lock_sec,
        )

    # ------------------------------------------------------------------ io
    @staticmethod
    def _empty_document() -> dict[str, Any]:
        return {
            "kind": DOCUMENT_KIND,
            "schema_version": SCHEMA_VERSION,
            "synthetic": True,
            "entries": [],
        }

    def _atomic_write(self, document: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(document, indent=2, sort_keys=True, default=str)
        fd, tmp_name = tempfile.mkstemp(
            prefix=self.path.name + ".",
            suffix=".tmp",
            dir=str(self.path.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            # os.replace is atomic on POSIX and Windows; retry briefly for
            # Windows sharing violations (AV scanners / sync clients).
            for attempt in range(20):
                try:
                    os.replace(tmp_name, self.path)
                    break
                except PermissionError:
                    if attempt == 19:
                        raise
                    time.sleep(0.05)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    @staticmethod
    def _is_custodian_document(doc: Any) -> bool:
        return (
            isinstance(doc, dict)
            and doc.get("kind") == DOCUMENT_KIND
            and doc.get("synthetic") is True
        )

    def _quarantine(self, reason: str, recovered_count: int = 0, discarded_count: int = 0) -> MemoryRecoveryInfo:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        quarantine = self.path.with_name(f"{self.path.name}.corrupt-{stamp}")
        os.replace(self.path, quarantine)
        info = MemoryRecoveryInfo(
            quarantined_filename=quarantine.name,
            reason=reason,
            recovered_count=recovered_count,
            discarded_count=discarded_count,
            timestamp_utc=datetime.now(timezone.utc),
        )
        self.last_recovery_info = info
        self.last_recovery = (
            f"quarantined corrupted memory to {quarantine.name}: {reason} "
            f"(recovered={recovered_count}, discarded={discarded_count})"
        )
        return info

    def _salvage_entries(self, raw_entries: list[Any]) -> tuple[list[MemoryRecord], int]:
        valid: list[MemoryRecord] = []
        seen: set[str] = set()
        discarded = 0
        for item in raw_entries:
            try:
                rec = MemoryRecord.model_validate(item)
                key = rec.dedupe_key()
                if key not in seen:
                    seen.add(key)
                    valid.append(rec)
            except (ValidationError, TypeError, ValueError):
                discarded += 1
        return valid, discarded

    def _load_unlocked(self) -> list[MemoryRecord]:
        if not self.path.exists():
            return []
        try:
            raw = self.path.read_text(encoding="utf-8-sig")
            doc = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            self._quarantine(type(exc).__name__, recovered_count=0, discarded_count=0)
            self._atomic_write(self._empty_document())
            return []

        if not self._is_custodian_document(doc):
            raise MemoryStoreError("not a Custodian synthetic memory document")

        entries = doc.get("entries")
        if not isinstance(entries, list):
            self._quarantine("InvalidEntriesType", recovered_count=0, discarded_count=0)
            self._atomic_write(self._empty_document())
            return []

        schema_mismatch = doc.get("schema_version") != SCHEMA_VERSION
        valid, discarded = self._salvage_entries(entries)

        if discarded > 0 or schema_mismatch:
            reason = "SchemaVersionMismatch" if schema_mismatch else "PartialEntryCorruption"
            self._quarantine(reason, recovered_count=len(valid), discarded_count=discarded)
            self._write_unlocked(valid)
            return valid

        return valid

    def _write_unlocked(self, records: list[MemoryRecord]) -> None:
        doc = self._empty_document()
        doc["entries"] = [r.model_dump(mode="json") for r in records]
        self._atomic_write(doc)

    # ------------------------------------------------------------- public
    def load(self) -> list[MemoryRecord]:
        with self._lock, self._file_lock():
            return self._load_unlocked()

    def add(self, record: MemoryRecord | dict[str, Any]) -> bool:
        """Persist a record. Returns False (and writes nothing) for duplicates."""
        rec = record if isinstance(record, MemoryRecord) else MemoryRecord.model_validate(record)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self._file_lock():
                records = self._load_unlocked()
                if any(r.dedupe_key() == rec.dedupe_key() for r in records):
                    return False
                records.append(rec)
                self._write_unlocked(records)
                return True

    def find_by_signature(self, signature: str) -> list[MemoryRecord]:
        return [r for r in self.load() if r.incident_signature == signature]

    def find_by_incident(self, incident_id: str) -> Optional[MemoryRecord]:
        return next((r for r in self.load() if r.incident_id == incident_id), None)

    def safe_reset(self) -> int:
        """Clear ONLY the synthetic memory file. Returns number of entries removed.

        Refuses foreign JSON files (including BOM-prefixed JSON) and preserves a
        quarantined backup of corrupted files before resetting.
        """
        with self._lock:
            if self.path.suffix.lower() != ".json":
                raise UnsafeResetError("refusing to reset a non-.json memory path")
            if self.path.exists() and self.path.is_dir():
                raise UnsafeResetError("refusing to reset a directory")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self._file_lock():
                removed = 0
                if self.path.exists():
                    try:
                        # utf-8-sig handles BOM so BOM-prefixed foreign JSON is
                        # detected as foreign rather than treated as corrupt.
                        doc = json.loads(self.path.read_text(encoding="utf-8-sig"))
                    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                        # Preserve a backup of corrupted data before clearing.
                        self._quarantine(f"ResetCorruptedMemory:{type(exc).__name__}", 0, 0)
                        doc = None
                    if doc is not None:
                        if not self._is_custodian_document(doc):
                            raise UnsafeResetError(
                                "refusing to reset a file that is not Custodian synthetic memory"
                            )
                        removed = len(doc.get("entries") or [])
                self._atomic_write(self._empty_document())
                return removed
