"""Central deterministic Tool Permission Guard (`ToolGuard`).

Every sub-agent tool call MUST pass through `ToolGuard.execute(...)`.
Enforces:
  1. Explicit static allowlist of 9 synthetic/controlled tools.
  2. Rejection of any unlisted tool name, arbitrary shell/Python execution, or
     host-path traversal / absolute host path access.
  3. Structured `ToolPermissionError` and incident audit logging on both allowed
     and denied tool invocations.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Optional

ALLOWED_TOOLS: frozenset[str] = frozenset({
    "read_synthetic_logs",
    "read_synthetic_metrics",
    "read_simulated_commits",
    "read_synthetic_memory",
    "run_allowlisted_verifier",
    "request_human_approval",
    "execute_approved_revert",
    "write_synthetic_memory",
    "send_simulated_opsnotify",
})

_FORBIDDEN_PATH_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?:^|[\s'\"])(?:[A-Za-z]:\\|\\\\)"),  # Windows drive / UNC paths
    re.compile(r"(?:^|[\s'\"])/(?:etc|proc|sys|var|home|root|usr|bin|tmp|dev|Users)/"),  # POSIX host paths
    re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)"),  # parent directory traversal
]

_FORBIDDEN_EXEC_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)\b(?:os\.system|subprocess\.popen|eval\(|exec\(|__import__|rm\s+-rf|powershell|cmd\.exe|/bin/sh|/bin/bash)\b"),
]


class ToolPermissionError(PermissionError):
    """Structured permission error raised when ToolGuard blocks a call."""

    http_status = 403
    code = "tool_permission_denied"

    def __init__(self, tool_name: str, reason: str, actor: str = "unknown"):
        self.tool_name = tool_name
        self.reason = reason
        self.actor = actor
        super().__init__(f"ToolGuard denied '{tool_name}' for {actor}: {reason}")


AuditHook = Callable[[str, str, str, dict[str, Any]], None]


class ToolGuard:
    """Deterministic allowlist guard for all Custodian sub-agent tool calls."""

    def __init__(self, audit_hook: Optional[AuditHook] = None):
        self._audit_hook = audit_hook

    def _emit_audit(self, incident_id: str, event_type: str, actor: str, details: dict[str, Any]) -> None:
        if self._audit_hook is not None and incident_id:
            self._audit_hook(incident_id, event_type, actor, details)

    @staticmethod
    def _inspect_value(val: Any) -> Optional[str]:
        if isinstance(val, str):
            for pat in _FORBIDDEN_PATH_PATTERNS:
                if pat.search(val):
                    return "host filesystem path or path traversal is forbidden"
            for pat in _FORBIDDEN_EXEC_PATTERNS:
                if pat.search(val):
                    return "arbitrary shell or Python execution payload is forbidden"
        elif isinstance(val, dict):
            for k, v in val.items():
                err = ToolGuard._inspect_value(k) or ToolGuard._inspect_value(v)
                if err:
                    return err
        elif isinstance(val, (list, tuple, set)):
            for item in val:
                err = ToolGuard._inspect_value(item)
                if err:
                    return err
        return None

    def validate(
        self,
        tool_name: str,
        *,
        incident_id: str,
        actor: str,
        arguments: Optional[dict[str, Any]] = None,
    ) -> None:
        if not isinstance(tool_name, str) or tool_name not in ALLOWED_TOOLS:
            reason = f"tool '{tool_name}' is not in the ToolGuard allowlist"
            self._emit_audit(
                incident_id,
                "TOOL_PERMISSION_DENIED",
                actor,
                {"tool_name": str(tool_name), "reason": reason},
            )
            raise ToolPermissionError(str(tool_name), reason, actor=actor)

        if arguments:
            arg_err = self._inspect_value(arguments)
            if arg_err is not None:
                self._emit_audit(
                    incident_id,
                    "TOOL_PERMISSION_DENIED",
                    actor,
                    {"tool_name": tool_name, "reason": arg_err},
                )
                raise ToolPermissionError(tool_name, arg_err, actor=actor)

    def execute(
        self,
        tool_name: str,
        func: Callable[..., Any],
        *,
        incident_id: str,
        actor: str,
        arguments: Optional[dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Any:
        """Validate tool permission, audit the invocation, and invoke `func`."""
        inspect_payload = dict(arguments or {})
        inspect_payload.update(kwargs)
        self.validate(tool_name, incident_id=incident_id, actor=actor, arguments=inspect_payload)
        self._emit_audit(
            incident_id,
            "TOOL_CALL_ALLOWED",
            actor,
            {"tool_name": tool_name},
        )
        try:
            result = func(**kwargs)
        except Exception as exc:
            self._emit_audit(
                incident_id,
                "TOOL_CALL_FAILED",
                actor,
                {"tool_name": tool_name, "error_type": type(exc).__name__},
            )
            raise
        self._emit_audit(
            incident_id,
            "TOOL_CALL_COMPLETED",
            actor,
            {"tool_name": tool_name},
        )
        return result
