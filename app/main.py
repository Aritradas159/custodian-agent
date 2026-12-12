"""FastAPI surface for Custodian (Stage 1 deterministic core + Stage 2 orchestration, no UI).

All endpoints operate on a 100% simulated environment.
Uses the TrueForge-Compatible Approval Adapter (Round 1 Standalone) —
development-only standalone identity boundary, NOT live TrueForge Tool Approval.
Production deployments enforce separate RBAC/SSO for initiator vs. approver.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.approval_adapter import ApprovalAuthError
from app.mcp_tools.opsnotify_mcp import OpsNotifyMCP
from app.memory_store import MemoryStore, MemoryStoreError, UnsafeResetError
from app.orchestrator import CustodianOrchestrator, TriageRequest
from app.schemas import (
    APPROVAL_ADAPTER_LABEL,
    APPROVAL_ADAPTER_NOTICE,
    ENVIRONMENT_LABEL,
    SIMULATED_MCP_LABEL,
    ApprovalSubmission,
    RejectionSubmission,
)
from app.state_machine import ApprovalExpiryService, CustodianEngine, CustodianError
from app.tool_guard import ToolPermissionError


class CreateIncident(BaseModel):
    scenario_id: str = "checkout_5xx"


class UnlockApproverBody(BaseModel):
    approver_id: str


def _extract_cred(*candidates: Optional[str]) -> Optional[str]:
    for value in candidates:
        if value is not None and value.strip():
            return value
    return None


def create_app(
    engine: Optional[CustodianEngine] = None,
    expiry_poll_interval_sec: float = 0.5,
    notifier: Optional[OpsNotifyMCP] = None,
) -> FastAPI:
    notif = notifier or (engine.notifier if engine is not None and engine.notifier is not None else OpsNotifyMCP())
    eng_instance = engine or CustodianEngine(memory=MemoryStore(), notifier=notif)
    if eng_instance.notifier is None:
        eng_instance.notifier = notif
    orchestrator = CustodianOrchestrator(engine=eng_instance, notifier=notif)
    expiry_service = ApprovalExpiryService(eng_instance, poll_interval_sec=expiry_poll_interval_sec)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        expiry_service.start()
        try:
            yield
        finally:
            expiry_service.stop()

    app = FastAPI(
        title="Custodian (Stage 1 + Stage 2 core)",
        version="0.3.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.engine = eng_instance
    app.state.orchestrator = orchestrator
    app.state.notifier = notif
    app.state.expiry_service = expiry_service

    static_dir = Path(__file__).resolve().parent / "static"
    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(static_dir / "index.html")

    # -------------------------------------------------------- error handlers
    @app.exception_handler(ApprovalAuthError)
    async def _auth_error(_: Request, exc: ApprovalAuthError):
        return JSONResponse(
            status_code=exc.http_status,
            content={"error": exc.code, "detail": str(exc)},
        )

    @app.exception_handler(ToolPermissionError)
    async def _tool_perm_error(_: Request, exc: ToolPermissionError):
        return JSONResponse(
            status_code=exc.http_status,
            content={"error": exc.code, "detail": str(exc)},
        )

    @app.exception_handler(CustodianError)
    async def _custodian_error(_: Request, exc: CustodianError):
        return JSONResponse(
            status_code=exc.http_status,
            content={"error": exc.code, "detail": str(exc)},
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError):
        fields = [
            ".".join(str(loc) for loc in err.get("loc", ())[1:])
            for err in exc.errors()
        ]
        summary = ", ".join(f for f in fields if f) or "request body"
        return JSONResponse(
            status_code=400,
            content={"error": "validation_error", "detail": f"invalid request payload ({summary})"},
        )

    @app.exception_handler(UnsafeResetError)
    async def _unsafe_reset(_: Request, exc: UnsafeResetError):
        return JSONResponse(
            status_code=409,
            content={"error": "unsafe_memory_reset", "detail": str(exc)},
        )

    @app.exception_handler(MemoryStoreError)
    async def _memory_error(_: Request, _exc: MemoryStoreError):
        return JSONResponse(
            status_code=500,
            content={"error": "memory_store_error", "detail": "synthetic memory store error"},
        )

    @app.exception_handler(Exception)
    async def _unhandled_error(_: Request, _exc: Exception):
        return JSONResponse(
            status_code=500,
            content={"error": "internal_error", "detail": "an internal error occurred"},
        )

    def eng() -> CustodianEngine:
        return app.state.engine

    def orch() -> CustodianOrchestrator:
        return app.state.orchestrator

    # --------------------------------------------------------------- routes
    @app.get("/health")
    def health():
        return {
            "status": "ok",
            "environment": ENVIRONMENT_LABEL,
            "approval_adapter": APPROVAL_ADAPTER_LABEL,
            "approval_adapter_notice": APPROVAL_ADAPTER_NOTICE,
            "interfaces": SIMULATED_MCP_LABEL,
            "expiry_service_running": app.state.expiry_service.running,
        }

    # --- Stage 2 Orchestrated Triage ---
    @app.post("/api/triage")
    def triage(
        body: TriageRequest = TriageRequest(),
        x_initiator_key: Optional[str] = Header(default=None),
        x_approver_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        """Run the 7-step orchestrated triage workflow.

        NEVER returns the raw `approval_token` in the response.
        """
        actor = eng().approval_adapter.authenticate_initiator(
            _extract_cred(x_initiator_key, x_approver_key, authorization)
        )
        return orch().run_triage(body, initiated_by=actor.actor_id)

    # --- Stage 1 Incident Lifecycle ---
    @app.post("/api/incidents")
    def create_incident(
        body: CreateIncident = CreateIncident(),
        x_initiator_key: Optional[str] = Header(default=None),
        x_approver_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        actor = eng().approval_adapter.authenticate_initiator(
            _extract_cred(x_initiator_key, x_approver_key, authorization)
        )
        return eng().create_incident(body.scenario_id, initiated_by=actor.actor_id)

    @app.get("/api/incidents")
    def list_incidents():
        return {"incidents": eng().list_incidents()}

    @app.post("/api/incidents/{incident_id}/investigate")
    def investigate(incident_id: str):
        # NEVER returns the raw approval_token; returns token-free summary only.
        summary = eng().investigate(incident_id)
        return {"approval_challenge": summary, "incident": eng().get_incident(incident_id)}

    # --- Operator Approval Channel (Simulated Round 1 Standalone) ---
    # Production deployments enforce separate RBAC/SSO for initiator vs. approver.
    @app.get("/api/approvals/pending")
    def list_pending_approvals(
        x_approver_key: Optional[str] = Header(default=None),
        x_initiator_key: Optional[str] = Header(default=None),
        x_admin_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        approver = eng().approval_adapter.authenticate_approver(
            _extract_cred(x_approver_key, authorization, x_initiator_key, x_admin_key)
        )
        return {"pending": eng().list_pending_approvals(approver)}

    @app.get("/api/approvals/pending/{incident_id}")
    @app.get("/api/approvals/{incident_id}")
    def get_pending_approval(
        incident_id: str,
        x_approver_key: Optional[str] = Header(default=None),
        x_initiator_key: Optional[str] = Header(default=None),
        x_admin_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        """Simulated operator-channel endpoint returning pending approval details + token.

        Production deployments enforce separate RBAC for initiator vs. approver.
        """
        approver = eng().approval_adapter.authenticate_approver(
            _extract_cred(x_approver_key, authorization, x_initiator_key, x_admin_key)
        )
        return eng().get_pending_approval(incident_id, approver)

    @app.post("/api/incidents/{incident_id}/approve")
    def approve(
        incident_id: str,
        body: ApprovalSubmission,
        x_approver_key: Optional[str] = Header(default=None),
        x_initiator_key: Optional[str] = Header(default=None),
        x_admin_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        approver = eng().approval_adapter.authenticate_approver(
            _extract_cred(x_approver_key, authorization, x_initiator_key, x_admin_key)
        )
        return eng().approve(incident_id, body, approver)

    @app.post("/api/incidents/{incident_id}/reject")
    def reject(
        incident_id: str,
        body: RejectionSubmission,
        x_approver_key: Optional[str] = Header(default=None),
        x_initiator_key: Optional[str] = Header(default=None),
        x_admin_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        approver = eng().approval_adapter.authenticate_approver(
            _extract_cred(x_approver_key, authorization, x_initiator_key, x_admin_key)
        )
        return eng().reject(incident_id, body, approver)

    @app.post("/api/admin/incidents/{incident_id}/unlock")
    def admin_unlock_approver(
        incident_id: str,
        body: UnlockApproverBody,
        x_admin_key: Optional[str] = Header(default=None),
        x_approver_key: Optional[str] = Header(default=None),
        x_initiator_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        admin = eng().approval_adapter.authenticate_admin(
            _extract_cred(x_admin_key, authorization, x_approver_key, x_initiator_key)
        )
        return eng().admin_unlock_approver(incident_id, body.approver_id, admin)

    @app.post("/api/incidents/{incident_id}/check-timeout")
    def check_timeout(incident_id: str):
        return {"timed_out": eng().check_timeout(incident_id), "incident": eng().get_incident(incident_id)}

    @app.get("/api/incidents/{incident_id}")
    def get_incident(incident_id: str):
        return eng().get_incident(incident_id)

    @app.get("/api/incidents/{incident_id}/report")
    def report(incident_id: str):
        return eng().report(incident_id)

    @app.get("/api/incidents/{incident_id}/timeline")
    def timeline(incident_id: str):
        return {"incident_id": incident_id, "events": eng().audit_trail(incident_id)}

    @app.get("/api/target")
    def target():
        return eng().env.target.snapshot()

    @app.get("/api/memory")
    def memory():
        entries = eng().memory.load()
        recovery = eng().memory.last_recovery_info
        return {
            "entries": entries,
            "recovery": recovery.model_dump(mode="json") if recovery else None,
        }

    @app.get("/api/notifications")
    def notifications(incident_id: Optional[str] = None):
        return {
            "interface": app.state.notifier.label,
            "notifications": app.state.notifier.list_notifications(incident_id=incident_id),
        }

    @app.post("/api/memory/reset")
    def memory_reset(
        x_admin_key: Optional[str] = Header(default=None),
        x_approver_key: Optional[str] = Header(default=None),
        x_initiator_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        eng().approval_adapter.authenticate_admin(
            _extract_cred(x_admin_key, authorization, x_approver_key, x_initiator_key)
        )
        removed = eng().memory.safe_reset()
        recovery = eng().memory.last_recovery_info
        return {
            "removed": removed,
            "recovery": recovery.model_dump(mode="json") if recovery else None,
        }

    @app.post("/api/reset")
    def reset_synthetic(
        x_admin_key: Optional[str] = Header(default=None),
        x_approver_key: Optional[str] = Header(default=None),
        x_initiator_key: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
    ):
        """Reset ONLY synthetic runtime state (incidents, simulated target, synthetic Memory & notifications)."""
        eng().approval_adapter.authenticate_admin(
            _extract_cred(x_admin_key, authorization, x_approver_key, x_initiator_key)
        )
        return eng().reset_synthetic_state()

    return app


app = create_app()
