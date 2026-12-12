"""Sub-Agent 3: Verification (`app/subagents/verifier.py`).

Labelled honestly as:
    "Allowlisted Isolated Subprocess Verifier (Railway-safe; Daytona sandbox proposed for Round 2)"

SECURITY:
  * NEVER executes arbitrary LLM-generated code or `exec()`.
  * Runs ONLY a pre-written, allowlisted Python verification script inside a
    fresh `tempfile.TemporaryDirectory()` with stripped environment
    (`env={"PYTHONNOUSERSITE": "1"}`) and a strict 5-second timeout.
  * Reproduces the genuine `TypeError` on culprit commit `a9f3c2d`, then tests
    clean rollback commit `7b1e4f0` and verifies assertions pass.
  * Supports `simulate_sandbox_failure=True` drill -> returns
    `verification_status="FAILED"`.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, ConfigDict

from app.simulated_mcp import SimulatedGitMCP
from app.subagents import AuditCallback, SkillMetadata, load_skill_metadata
from app.tool_guard import ToolGuard
from synthetic_data import scenario_checkout_5xx as scenario

SKILL_NAME = "sandbox-rollback-verifier"
ACTOR_NAME = "subagent:verifier"
ISOLATION_LABEL = "Allowlisted Isolated Subprocess Verifier (Railway-safe; Daytona sandbox proposed for Round 2)"
SUBPROCESS_TIMEOUT_SEC = 5

# Fixed, pre-written allowlisted verification script (never LLM-generated).
_ALLOWLISTED_VERIFIER_SCRIPT = '''\
import json
import sys
import buggy_pricing
import rollback_pricing

out = {
    "reproduction_passed": False,
    "rollback_passed": False,
    "bug_error_type": None,
    "bug_error_message": None,
    "rollback_result": None,
}

# 1. Reproduce genuine TypeError on culprit commit (legacy coupon with "rate" key).
try:
    buggy_pricing.apply_discount(100.0, {"rate": 0.1})
except Exception as exc:
    out["bug_error_type"] = type(exc).__name__
    out["bug_error_message"] = str(exc)
    if type(exc).__name__ == "TypeError":
        out["reproduction_passed"] = True

# 2. Verify clean rollback target handles legacy coupon and no-coupon cases.
res_coupon = rollback_pricing.apply_discount(100.0, {"rate": 0.1})
res_plain = rollback_pricing.apply_discount(100.0, None)
out["rollback_result"] = res_coupon
if res_coupon == 90.0 and res_plain == 100.0:
    out["rollback_passed"] = True

print(json.dumps(out))
sys.exit(0 if (out["reproduction_passed"] and out["rollback_passed"]) else 1)
'''


class VerificationSubAgentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str
    suspected_commit: str
    rollback_target: str
    expected_error_type: str = "TypeError"
    simulate_sandbox_failure: bool = False


class VerificationSubAgentOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    skill: SkillMetadata
    command_id: str
    reproduction_passed: bool
    rollback_passed: bool
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: float
    verification_status: str  # "PASSED" | "FAILED"
    isolation_label: str = ISOLATION_LABEL


class VerificationSubAgent:
    def __init__(
        self,
        git_mcp: SimulatedGitMCP,
        tool_guard: ToolGuard,
        audit_cb: Optional[AuditCallback] = None,
    ):
        self.git_mcp = git_mcp
        self.tool_guard = tool_guard
        self._audit_cb = audit_cb

    def _audit(self, incident_id: str, event_type: str, details: dict) -> None:
        if self._audit_cb is not None:
            self._audit_cb(incident_id, event_type, ACTOR_NAME, details)

    def run(self, inp: VerificationSubAgentInput) -> VerificationSubAgentOutput:
        skill = load_skill_metadata(SKILL_NAME)
        self._audit(
            inp.incident_id,
            "SKILL_LOADED",
            {"skill_name": skill.name, "skill_version": skill.version, "skill_file": skill.skill_file},
        )
        command_id = f"verify-{uuid.uuid4().hex[:10]}"

        if inp.simulate_sandbox_failure:
            output = VerificationSubAgentOutput(
                skill=skill,
                command_id=command_id,
                reproduction_passed=False,
                rollback_passed=False,
                exit_code=1,
                stdout="",
                stderr="simulated sandbox verification failure drill",
                duration_ms=1.0,
                verification_status="FAILED",
                isolation_label=ISOLATION_LABEL,
            )
            self._audit(
                inp.incident_id,
                "VERIFIER_FAILED",
                {"command_id": command_id, "simulated": True, "exit_code": 1},
            )
            return output

        def _fetch_sources() -> tuple[str, str]:
            buggy_src = self.git_mcp.file_at(inp.suspected_commit, scenario.BUG_FILE)
            clean_src = self.git_mcp.file_at(inp.rollback_target, scenario.BUG_FILE)
            return buggy_src, clean_src

        buggy_src, clean_src = self.tool_guard.execute(
            "read_simulated_commits",
            _fetch_sources,
            incident_id=inp.incident_id,
            actor=ACTOR_NAME,
        )

        def _run_isolated_subprocess() -> tuple[int, str, str, float]:
            t0 = time.monotonic()
            with tempfile.TemporaryDirectory(prefix="custodian_verify_") as tmpdir:
                tmp = Path(tmpdir)
                (tmp / "buggy_pricing.py").write_text(buggy_src, encoding="utf-8")
                (tmp / "rollback_pricing.py").write_text(clean_src, encoding="utf-8")
                script_path = tmp / "verify_rollback.py"
                script_path.write_text(_ALLOWLISTED_VERIFIER_SCRIPT, encoding="utf-8")
                try:
                    proc = subprocess.run(
                        [sys.executable, str(script_path)],
                        cwd=str(tmp),
                        env={"PYTHONNOUSERSITE": "1"},
                        capture_output=True,
                        text=True,
                        timeout=SUBPROCESS_TIMEOUT_SEC,
                    )
                    dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
                    return proc.returncode, proc.stdout.strip(), proc.stderr.strip(), dur_ms
                except subprocess.TimeoutExpired:
                    dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
                    return 124, "", f"verifier timed out after {SUBPROCESS_TIMEOUT_SEC}s", dur_ms

        exit_code, stdout, stderr, duration_ms = self.tool_guard.execute(
            "run_allowlisted_verifier",
            _run_isolated_subprocess,
            incident_id=inp.incident_id,
            actor=ACTOR_NAME,
        )

        repro_ok = False
        rollback_ok = False
        if exit_code == 0 and stdout:
            try:
                parsed = json.loads(stdout)
                repro_ok = bool(parsed.get("reproduction_passed")) and (
                    parsed.get("bug_error_type") == inp.expected_error_type
                )
                rollback_ok = bool(parsed.get("rollback_passed"))
            except json.JSONDecodeError:
                repro_ok = False
                rollback_ok = False

        status = "PASSED" if (exit_code == 0 and repro_ok and rollback_ok) else "FAILED"
        output = VerificationSubAgentOutput(
            skill=skill,
            command_id=command_id,
            reproduction_passed=repro_ok,
            rollback_passed=rollback_ok,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            verification_status=status,
            isolation_label=ISOLATION_LABEL,
        )
        self._audit(
            inp.incident_id,
            "VERIFIER_PASSED" if status == "PASSED" else "VERIFIER_FAILED",
            {
                "command_id": command_id,
                "exit_code": exit_code,
                "reproduction_passed": repro_ok,
                "rollback_passed": rollback_ok,
                "duration_ms": duration_ms,
                "isolation_label": ISOLATION_LABEL,
            },
        )
        return output
