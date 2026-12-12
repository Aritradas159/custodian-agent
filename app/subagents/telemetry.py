"""Sub-Agent 1: Telemetry (`app/subagents/telemetry.py`).

Queries `Logs-MCP` and `Metrics-MCP` via `ToolGuard` (concurrently), performs
real measured Context Engineering on the 2,500 synthetic log lines, and handles
Logs-MCP 503 retries + Metrics-MCP / dual outage drills honestly without ever
fabricating missing telemetry.
"""

from __future__ import annotations

import json
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.simulated_mcp import SimulatedLogsMCP, SimulatedMCPServiceError, SimulatedMetricsMCP
from app.subagents import AuditCallback, SkillMetadata, load_skill_metadata
from app.tool_guard import ToolGuard

SKILL_NAME = "log-anomaly-extractor"
ACTOR_NAME = "subagent:telemetry"
TOKEN_ESTIMATE_LABEL = "chars // 4 estimate (not live tokenizer)"


class TelemetryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str
    service_id: str
    endpoint: str
    simulate_logs_503: bool = False
    simulate_metrics_outage: bool = False


class ContextEngineeringStats(BaseModel):
    model_config = ConfigDict(extra="forbid")

    raw_record_count: int
    filtered_record_count: int
    raw_bytes: int
    summary_bytes: int
    compression_ratio: float
    estimated_raw_tokens: int
    estimated_summary_tokens: int
    token_estimation_method: str = TOKEN_ESTIMATE_LABEL


class TelemetryOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill: SkillMetadata
    evidence_completeness: str  # "COMPLETE" | "PARTIAL" | "NONE"
    confidence_level: str       # "HIGH" | "MEDIUM" | "LOW" | "NONE"
    should_abort: bool = False
    logs_available: bool
    metrics_available: bool
    logs_retries_attempted: int = 0
    anomaly_summary: Optional[dict[str, Any]] = None
    metrics_summary: Optional[dict[str, Any]] = None
    context_engineering: Optional[ContextEngineeringStats] = None
    missing_evidence: list[str] = Field(default_factory=list)
    confirmed_facts: list[str] = Field(default_factory=list)


class TelemetrySubAgent:
    def __init__(
        self,
        logs_mcp: SimulatedLogsMCP,
        metrics_mcp: SimulatedMetricsMCP,
        tool_guard: ToolGuard,
        audit_cb: Optional[AuditCallback] = None,
        retry_delays: tuple[float, ...] = (0.05, 0.1),
    ):
        self.logs_mcp = logs_mcp
        self.metrics_mcp = metrics_mcp
        self.tool_guard = tool_guard
        self._audit_cb = audit_cb
        self._retry_delays = retry_delays

    def _audit(self, incident_id: str, event_type: str, details: dict[str, Any]) -> None:
        if self._audit_cb is not None:
            self._audit_cb(incident_id, event_type, ACTOR_NAME, details)

    def _fetch_logs_with_retry(self, inp: TelemetryInput) -> tuple[Optional[list[dict[str, Any]]], int, Optional[str]]:
        retries = 0
        last_err: Optional[str] = None
        max_attempts = 1 + len(self._retry_delays)
        for attempt in range(max_attempts):
            try:
                logs = self.tool_guard.execute(
                    "read_synthetic_logs",
                    self.logs_mcp.fetch_all,
                    incident_id=inp.incident_id,
                    actor=ACTOR_NAME,
                    simulate_logs_503=inp.simulate_logs_503,
                )
                return logs, retries, None
            except SimulatedMCPServiceError as exc:
                last_err = str(exc)
                if attempt < len(self._retry_delays):
                    delay = self._retry_delays[attempt]
                    retries += 1
                    self._audit(
                        inp.incident_id,
                        "LOGS_MCP_RETRY",
                        {
                            "attempt": retries,
                            "backoff_sec": delay,
                            "status_code": exc.status_code,
                        },
                    )
                    time.sleep(delay)
        self._audit(
            inp.incident_id,
            "LOGS_MCP_OUTAGE",
            {"retries_exhausted": retries, "error": last_err or "503"},
        )
        return None, retries, last_err

    def _fetch_metrics(self, inp: TelemetryInput) -> tuple[Optional[dict[str, Any]], Optional[str]]:
        try:
            def _read():
                summary = self.metrics_mcp.summary(simulate_metrics_outage=inp.simulate_metrics_outage)
                spike = self.metrics_mcp.first_spike_minute(simulate_metrics_outage=inp.simulate_metrics_outage)
                return {**summary, "first_spike_minute": spike}

            data = self.tool_guard.execute(
                "read_synthetic_metrics",
                _read,
                incident_id=inp.incident_id,
                actor=ACTOR_NAME,
            )
            return data, None
        except SimulatedMCPServiceError as exc:
            self._audit(
                inp.incident_id,
                "METRICS_MCP_OUTAGE",
                {"status_code": exc.status_code, "error": str(exc)},
            )
            return None, str(exc)

    def run(self, inp: TelemetryInput) -> TelemetryOutput:
        skill = load_skill_metadata(SKILL_NAME)
        self._audit(
            inp.incident_id,
            "SKILL_LOADED",
            {"skill_name": skill.name, "skill_version": skill.version, "skill_file": skill.skill_file},
        )

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_logs = pool.submit(self._fetch_logs_with_retry, inp)
            f_metrics = pool.submit(self._fetch_metrics, inp)
            raw_logs, retries, logs_err = f_logs.result()
            metrics_data, metrics_err = f_metrics.result()

        missing: list[str] = []
        facts: list[str] = []
        anomaly_summary: Optional[dict[str, Any]] = None
        ce_stats: Optional[ContextEngineeringStats] = None

        if raw_logs is not None:
            filtered = [
                line for line in raw_logs
                if line["service"] == inp.service_id
                and line["endpoint"] == inp.endpoint
                and line["status"] >= 500
            ]
            sigs = Counter((e.get("error") or {}).get("type", "unknown") for e in filtered)
            top_type, top_count = (sigs.most_common(1)[0] if sigs else ("none", 0))
            top = next((e for e in filtered if (e.get("error") or {}).get("type") == top_type), None)
            anomaly_summary = {
                "service": inp.service_id,
                "endpoint": inp.endpoint,
                "total_lines_scanned": len(raw_logs),
                "endpoint_5xx_count": len(filtered),
                "error_types": dict(sigs),
                "dominant_error_type": top_type,
                "dominant_error_count": top_count,
                "dominant_error_message": (top or {}).get("error", {}).get("message"),
                "dominant_stack": (top or {}).get("error", {}).get("stack", []),
                "first_error_at": filtered[0]["timestamp"] if filtered else None,
                "commits_seen_in_errors": sorted({e["commit"] for e in filtered if e["status"] == 500}),
            }

            # Real measured Context Engineering compression stats.
            raw_serialized = "\n".join(json.dumps(r, separators=(",", ":")) for r in raw_logs)
            summary_serialized = json.dumps(anomaly_summary, separators=(",", ":"), sort_keys=True)
            raw_bytes = len(raw_serialized.encode("utf-8"))
            summary_bytes = len(summary_serialized.encode("utf-8"))
            ratio = round(raw_bytes / summary_bytes, 2) if summary_bytes > 0 else 0.0
            ce_stats = ContextEngineeringStats(
                raw_record_count=len(raw_logs),
                filtered_record_count=len(filtered),
                raw_bytes=raw_bytes,
                summary_bytes=summary_bytes,
                compression_ratio=ratio,
                estimated_raw_tokens=len(raw_serialized) // 4,
                estimated_summary_tokens=len(summary_serialized) // 4,
            )
            facts.append(
                f"Scanned {len(raw_logs)} synthetic logs for {inp.service_id}: "
                f"{len(filtered)} 5xx errors on {inp.endpoint} "
                f"(dominant {top_type}: {top_count} occurrences)."
            )
        else:
            missing.append(f"Logs-MCP unavailable after {retries} retries ({logs_err})")

        if metrics_data is not None:
            facts.append(
                f"Metrics-MCP shows {inp.endpoint} error ratio shifted from "
                f"{metrics_data['orders_error_ratio_before_deploy']} before deploy "
                f"to {metrics_data['orders_error_ratio_after_deploy']} after deploy "
                f"(first spike {metrics_data['first_spike_minute']})."
            )
        else:
            missing.append(f"Metrics-MCP unavailable ({metrics_err}); error ratios and latencies not fabricated")

        logs_ok = raw_logs is not None
        metrics_ok = metrics_data is not None
        if logs_ok and metrics_ok:
            completeness, confidence, abort = "COMPLETE", "HIGH", False
        elif logs_ok or metrics_ok:
            completeness, confidence, abort = "PARTIAL", "MEDIUM", False
        else:
            completeness, confidence, abort = "NONE", "NONE", True

        output = TelemetryOutput(
            skill=skill,
            evidence_completeness=completeness,
            confidence_level=confidence,
            should_abort=abort,
            logs_available=logs_ok,
            metrics_available=metrics_ok,
            logs_retries_attempted=retries,
            anomaly_summary=anomaly_summary,
            metrics_summary=metrics_data,
            context_engineering=ce_stats,
            missing_evidence=missing,
            confirmed_facts=facts,
        )
        self._audit(
            inp.incident_id,
            "TELEMETRY_COMPLETED",
            {
                "evidence_completeness": completeness,
                "confidence_level": confidence,
                "logs_available": logs_ok,
                "metrics_available": metrics_ok,
                "should_abort": abort,
            },
        )
        return output
