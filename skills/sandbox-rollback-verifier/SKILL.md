# Skill: sandbox-rollback-verifier

- **Name:** `sandbox-rollback-verifier`
- **Version:** `1.0.0`
- **Description:** Executes an allowlisted, isolated subprocess verification script to reproduce the culprit commit bug and validate the clean rollback target.

## Purpose
Provide deterministic, executable proof that culprit commit `a9f3c2d` reproduces the observed `TypeError` and that rollback target `7b1e4f0` passes all assertions cleanly before requesting human approval.

## Inputs
- `incident_id`: Active incident identifier.
- `suspected_commit`: Commit SHA suspected of introducing the bug (`a9f3c2d`).
- `rollback_target`: Candidate clean rollback commit SHA (`7b1e4f0`).
- `expected_error_type`: Expected exception class name (`TypeError`).
- Optional drill flag: `simulate_sandbox_failure`.

## Instructions
1. Fetch the synthetic file contents for `suspected_commit` and `rollback_target` via `ToolGuard` (`read_simulated_commits`).
2. Invoke `run_allowlisted_verifier` via `ToolGuard`.
3. Write the synthetic target modules and a fixed, pre-written allowlisted verification script into a fresh `tempfile.TemporaryDirectory()`.
4. Run the verification script in an isolated subprocess with stripped environment (`env={"PYTHONNOUSERSITE": "1"}`) and a strict 5-second timeout.
5. Verify that `suspected_commit` raises the expected `TypeError` on a legacy coupon and that `rollback_target` succeeds cleanly (`apply_discount(100.0, {"rate": 0.1}) == 90.0`).
6. Return structured execution metrics (`command_id`, `reproduction_passed`, `rollback_passed`, `exit_code`, `stdout`, `stderr`, `duration_ms`, `verification_status`, `isolation_label`).

## Expected Output
A typed `VerificationSubAgentOutput` Pydantic object with `verification_status="PASSED"` only when both reproduction and rollback checks succeed with exit code 0.

## Safety Restrictions
- NEVER execute arbitrary LLM-generated code, shell commands, or `exec()`.
- Run ONLY the pre-written allowlisted verification script inside a temporary directory with stripped environment and 5-second timeout.
- Label honestly as `"Allowlisted Isolated Subprocess Verifier (Railway-safe; Daytona sandbox proposed for Round 2)"`.

## Failure Handling
- If `simulate_sandbox_failure=True`, subprocess times out, exit code is non-zero, or either check fails: return `verification_status="FAILED"`.
- On verification failure, the orchestrator MUST transition to `SAFETY_ABORTED`, escalate via `OpsNotify-MCP`, and NEVER enter `AWAITING_HUMAN_APPROVAL`.
