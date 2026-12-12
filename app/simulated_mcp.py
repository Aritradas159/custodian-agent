"""Simulated MCP Interfaces + simulated deployment target.

These classes *mimic the shape* of MCP tool servers (Logs-MCP, Metrics-MCP,
GitHub-MCP, deployment target) but operate exclusively on in-memory synthetic
scenario data. They make ZERO network calls and touch no real system.
"""

from __future__ import annotations

import threading
from collections import Counter
from contextlib import contextmanager
from typing import Any, Iterator

from app.schemas import SIMULATED_MCP_LABEL
from synthetic_data import scenario_checkout_5xx as scenario


class SimulatedMCPServiceError(RuntimeError):
    """Raised when a simulated MCP service outage drill is active (e.g. HTTP 503)."""

    def __init__(self, service: str, status_code: int = 503, detail: str = "service unavailable"):
        self.service = service
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"{service} HTTP {status_code}: {detail}")


class SimulatedLogsMCP:
    label = f"{SIMULATED_MCP_LABEL}: Logs-MCP"

    def __init__(self, logs: list[dict[str, Any]]):
        self._logs = logs

    def fetch_all(self, *, simulate_logs_503: bool = False) -> list[dict[str, Any]]:
        if simulate_logs_503:
            raise SimulatedMCPServiceError("Logs-MCP", 503, "simulated Logs-MCP 503 outage")
        return list(self._logs)

    def query(
        self,
        service: str,
        endpoint: str | None = None,
        min_status: int = 0,
        *,
        simulate_logs_503: bool = False,
    ) -> list[dict[str, Any]]:
        if simulate_logs_503:
            raise SimulatedMCPServiceError("Logs-MCP", 503, "simulated Logs-MCP 503 outage")
        return [
            l for l in self._logs
            if l["service"] == service
            and (endpoint is None or l["endpoint"] == endpoint)
            and l["status"] >= min_status
        ]

    def error_summary(
        self,
        service: str,
        endpoint: str,
        *,
        simulate_logs_503: bool = False,
    ) -> dict[str, Any]:
        errors = self.query(service, endpoint, min_status=500, simulate_logs_503=simulate_logs_503)
        sigs = Counter((e.get("error") or {}).get("type", "unknown") for e in errors)
        top_type, top_count = (sigs.most_common(1)[0] if sigs else ("none", 0))
        top = next((e for e in errors if (e.get("error") or {}).get("type") == top_type), None)
        return {
            "total_lines_scanned": len(self._logs),
            "endpoint_5xx_count": len(errors),
            "error_types": dict(sigs),
            "dominant_error_type": top_type,
            "dominant_error_count": top_count,
            "dominant_error_message": (top or {}).get("error", {}).get("message"),
            "dominant_stack": (top or {}).get("error", {}).get("stack", []),
            "first_error_at": errors[0]["timestamp"] if errors else None,
            "commits_seen_in_errors": sorted({e["commit"] for e in errors if e["status"] == 500}),
        }


class SimulatedMetricsMCP:
    label = f"{SIMULATED_MCP_LABEL}: Metrics-MCP"

    def __init__(self, metrics: dict[str, Any]):
        self._metrics = metrics

    def summary(self, *, simulate_metrics_outage: bool = False) -> dict[str, Any]:
        if simulate_metrics_outage:
            raise SimulatedMCPServiceError("Metrics-MCP", 503, "simulated Metrics-MCP 503 outage")
        return dict(self._metrics["summary"])

    def series(self, *, simulate_metrics_outage: bool = False) -> list[dict[str, Any]]:
        if simulate_metrics_outage:
            raise SimulatedMCPServiceError("Metrics-MCP", 503, "simulated Metrics-MCP 503 outage")
        return list(self._metrics["series"])

    def first_spike_minute(self, threshold: float = 0.05, *, simulate_metrics_outage: bool = False) -> str | None:
        if simulate_metrics_outage:
            raise SimulatedMCPServiceError("Metrics-MCP", 503, "simulated Metrics-MCP 503 outage")
        return next((s["timestamp"] for s in self._metrics["series"] if s["orders_error_ratio"] >= threshold), None)


class TargetWriteDenied(PermissionError):
    pass


class SimulatedGitMCP:
    label = f"{SIMULATED_MCP_LABEL}: GitHub-MCP"

    def __init__(self, repo: dict[str, Any], target: "SimulatedDeploymentTarget | None" = None):
        self._repo = repo
        self._target = target

    def deployments(self) -> list[dict[str, Any]]:
        return list(self._repo["deployments"])

    def commit(self, sha: str) -> dict[str, Any]:
        c = next(c for c in self._repo["commits"] if c["sha"] == sha)
        return {k: v for k, v in c.items() if k != "tree"}

    def commits(self) -> list[dict[str, Any]]:
        return [{k: v for k, v in c.items() if k != "tree"} for c in self._repo["commits"]]

    def file_at(self, sha: str, path: str) -> str:
        return next(c for c in self._repo["commits"] if c["sha"] == sha)["tree"][path]

    def diff(self, sha: str) -> str | None:
        return self._repo["diffs"].get(sha)

    def revert(self, to_commit: str, incident_id: str, expected_from_commit: str | None = None) -> dict[str, Any]:
        """Simulated `git revert` — strictly blocked unless the Stage 1 state
        machine has opened an approved write window on the simulated target."""
        if self._target is None or self._target.read_only:
            raise TargetWriteDenied(
                "simulated git revert blocked: requires approved Stage 1 execution window"
            )
        return self._target.rollback(
            to_commit,
            incident_id=incident_id,
            expected_from_commit=expected_from_commit,
        )

    @property
    def head(self) -> str:
        return self._repo["head"]

    @property
    def rollback_target(self) -> str:
        return self._repo["rollback_target"]


class SimulatedDeploymentTarget:
    """Simulated `checkout-api` deployment. Read-only unless the state machine
    opens a write window during APPROVED_EXECUTING."""

    label = f"{SIMULATED_MCP_LABEL}: deployment target (simulated)"

    def __init__(self, service_id: str, deployed_commit: str, known_commits: list[str]):
        self.service_id = service_id
        self.deployed_commit = deployed_commit
        self._initial_commit = deployed_commit
        self._known = set(known_commits)
        self._writable = False
        self._mutex = threading.Lock()
        self.write_count = 0
        self.history: list[dict[str, Any]] = []

    @property
    def read_only(self) -> bool:
        return not self._writable

    @contextmanager
    def _write_window(self) -> Iterator[None]:
        """Only `state_machine.CustodianEngine` should use this."""
        with self._mutex:
            self._writable = True
            try:
                yield
            finally:
                self._writable = False

    def rollback(
        self,
        to_commit: str,
        incident_id: str,
        expected_from_commit: str | None = None,
    ) -> dict[str, Any]:
        if not self._writable:
            raise TargetWriteDenied("simulated target is read-only (no approved execution window)")
        if to_commit not in self._known:
            raise ValueError(f"unknown commit {to_commit}")
        if expected_from_commit is not None and self.deployed_commit != expected_from_commit:
            raise ValueError(
                f"target commit mismatch: expected {expected_from_commit}, currently at {self.deployed_commit}"
            )
        if to_commit == self.deployed_commit:
            raise ValueError(f"no-op rollback rejected: target already at {to_commit}")
        previous = self.deployed_commit
        self.deployed_commit = to_commit
        self.write_count += 1
        record = {"incident_id": incident_id, "from": previous, "to": to_commit}
        self.history.append(record)
        return record

    def reset_synthetic(self) -> None:
        with self._mutex:
            self.deployed_commit = self._initial_commit
            self.write_count = 0
            self.history.clear()
            self._writable = False

    def snapshot(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "service_id": self.service_id,
            "deployed_commit": self.deployed_commit,
            "read_only": self.read_only,
            "write_count": self.write_count,
            "history": list(self.history),
        }


class SimulatedEnvironment:
    """Bundle of simulated interfaces for one synthetic scenario."""

    def __init__(self, seed: int = scenario.DEFAULT_SEED):
        self.bundle = scenario.generate_scenario(seed)
        self.target = SimulatedDeploymentTarget(
            service_id=self.bundle["service_id"],
            deployed_commit=self.bundle["git"]["deployed_commit"],
            known_commits=[c["sha"] for c in self.bundle["git"]["commits"]],
        )
        self.logs = SimulatedLogsMCP(self.bundle["logs"])
        self.metrics = SimulatedMetricsMCP(self.bundle["metrics"])
        self.git = SimulatedGitMCP(self.bundle["git"], target=self.target)
