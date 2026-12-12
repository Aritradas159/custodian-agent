"""TrueForge-Compatible Approval Adapter (Round 1 Standalone).

IMPORTANT — HONEST LABELLING:
    This module implements a development-only standalone approval adapter for
    the Round 1 prototype. It is NOT genuine TrueForge Tool Approval and does
    NOT provide production-grade identity authentication.

    It defines an abstract `ApprovalAdapter` boundary so that in a future stage
    the standalone adapter can be replaced cleanly with a genuine TrueForge
    Tool Approval integration without changing the Custodian state machine.

Trust boundary enforced here:
    * Incident initiators (e.g. the triage agent) and human approvers have
      distinct identities and credentials.
    * Investigation responses NEVER expose raw approval tokens.
    * Only an authenticated approver whose identity differs from the incident
      initiator can retrieve a pending approval challenge or submit an
      approval/rejection decision.
    * Administrative recovery (unlocking a rate-limited approver or resetting
      synthetic Memory) requires a distinct authenticated admin identity.
"""

from __future__ import annotations

import hmac
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from app.schemas import APPROVAL_ADAPTER_LABEL


class ActorRole(str, Enum):
    INITIATOR = "initiator"
    APPROVER = "approver"
    ADMIN = "admin"


@dataclass(frozen=True)
class AuthenticatedActor:
    actor_id: str
    role: ActorRole
    adapter_label: str = APPROVAL_ADAPTER_LABEL


class ApprovalAuthError(Exception):
    http_status = 401
    code = "authentication_required"


class ApprovalForbiddenError(ApprovalAuthError):
    http_status = 403
    code = "authorization_forbidden"


class SelfApprovalForbiddenError(ApprovalForbiddenError):
    http_status = 403
    code = "self_approval_forbidden"


class ApprovalAdapter(ABC):
    """Interface that genuine TrueForge Tool Approval can implement later."""

    label: str = APPROVAL_ADAPTER_LABEL
    is_live_trueforge: bool = False

    @abstractmethod
    def authenticate_initiator(self, credential: Optional[str]) -> AuthenticatedActor:
        """Identify the caller creating/investigating an incident."""

    @abstractmethod
    def authenticate_approver(self, credential: Optional[str]) -> AuthenticatedActor:
        """Authenticate a human approver. Raises ApprovalAuthError if invalid."""

    @abstractmethod
    def authenticate_admin(self, credential: Optional[str]) -> AuthenticatedActor:
        """Authenticate an administrator for recovery/reset actions."""

    def ensure_not_self_approval(self, initiator_id: str, approver: AuthenticatedActor) -> None:
        if approver.role != ActorRole.APPROVER:
            raise ApprovalForbiddenError("caller does not hold approver role")
        if approver.actor_id == initiator_id:
            raise SelfApprovalForbiddenError(
                "incident initiator cannot approve or reject their own incident"
            )


# Development-only standalone credentials (synthetic, non-production).
# Can be overridden via environment variables for local development/testing.
DEFAULT_DEV_INITIATOR_KEYS: dict[str, str] = {
    "dev-initiator-agent-key": "synthetic-triage-agent",
}
DEFAULT_DEV_APPROVER_KEYS: dict[str, str] = {
    "dev-approver-oncall-1-key": "synthetic-oncall-1",
    "dev-approver-oncall-2-key": "synthetic-oncall-2",
}
DEFAULT_DEV_ADMIN_KEYS: dict[str, str] = {
    "dev-admin-recovery-key": "synthetic-admin-1",
}


class StandaloneApprovalAdapter(ApprovalAdapter):
    """TrueForge-Compatible Approval Adapter (Round 1 Standalone).

    Development-only key-mapped adapter. Not production authentication and not
    live TrueForge Tool Approval.
    """

    label = APPROVAL_ADAPTER_LABEL
    is_live_trueforge = False

    def __init__(
        self,
        initiator_keys: Optional[dict[str, str]] = None,
        approver_keys: Optional[dict[str, str]] = None,
        admin_keys: Optional[dict[str, str]] = None,
    ):
        self._initiator_keys = dict(initiator_keys or self._load_keys("CUSTODIAN_INITIATOR_KEY", DEFAULT_DEV_INITIATOR_KEYS, "synthetic-triage-agent"))
        self._approver_keys = dict(approver_keys or self._load_keys("CUSTODIAN_APPROVER_KEY", DEFAULT_DEV_APPROVER_KEYS, "synthetic-oncall-1"))
        self._admin_keys = dict(admin_keys or self._load_keys("CUSTODIAN_ADMIN_KEY", DEFAULT_DEV_ADMIN_KEYS, "synthetic-admin-1"))

    @staticmethod
    def _load_keys(env_var: str, defaults: dict[str, str], default_actor: str) -> dict[str, str]:
        override = os.environ.get(env_var, "").strip()
        if override:
            return {override: default_actor}
        return dict(defaults)

    @staticmethod
    def _lookup(mapping: dict[str, str], credential: Optional[str]) -> Optional[str]:
        if not credential or not isinstance(credential, str):
            return None
        token = credential.strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()
        if not token:
            return None
        for key, actor_id in mapping.items():
            if hmac.compare_digest(token, key):
                return actor_id
        return None

    def authenticate_initiator(self, credential: Optional[str]) -> AuthenticatedActor:
        if not credential:
            return AuthenticatedActor(actor_id="synthetic-triage-agent", role=ActorRole.INITIATOR)
        actor_id = self._lookup(self._initiator_keys, credential)
        if actor_id:
            return AuthenticatedActor(actor_id=actor_id, role=ActorRole.INITIATOR)
        # Allow an approver identity to initiate an incident, in which case
        # `initiated_by` records their actor_id and self-approval is still blocked.
        approver_id = self._lookup(self._approver_keys, credential)
        if approver_id:
            return AuthenticatedActor(actor_id=approver_id, role=ActorRole.INITIATOR)
        raise ApprovalAuthError("invalid initiator credential")

    def authenticate_approver(self, credential: Optional[str]) -> AuthenticatedActor:
        if not credential:
            raise ApprovalAuthError("approver authentication required")
        actor_id = self._lookup(self._approver_keys, credential)
        if actor_id:
            return AuthenticatedActor(actor_id=actor_id, role=ActorRole.APPROVER)
        if self._lookup(self._initiator_keys, credential):
            raise SelfApprovalForbiddenError("initiator credentials cannot be used to approve actions")
        raise ApprovalForbiddenError("invalid or unauthorized approver credential")

    def authenticate_admin(self, credential: Optional[str]) -> AuthenticatedActor:
        if not credential:
            raise ApprovalAuthError("admin authentication required")
        actor_id = self._lookup(self._admin_keys, credential)
        if actor_id:
            return AuthenticatedActor(actor_id=actor_id, role=ActorRole.ADMIN)
        raise ApprovalForbiddenError("invalid or unauthorized admin credential")
