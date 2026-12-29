"""Optional Bearer token authentication and role separation (admin vs viewer) for the lab API."""

import hashlib
import hmac
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict

from vulnerable_enterprise_agent.config import Settings

LabRole = Literal["admin", "viewer"]


class LabPrincipal(BaseModel):
    """Immutable authenticated caller identity for the lab API."""

    model_config = ConfigDict(frozen=True)

    subject: str
    role: LabRole
    auth_configured: bool = True


def _sha256_digest(secret: str) -> bytes:
    return hashlib.sha256(secret.encode("utf-8")).digest()


def _extract_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


class LabAuthenticator:
    """Enforces optional Bearer token auth with admin (control) vs viewer (read-only) roles."""

    def __init__(self, settings: Settings) -> None:
        self._admin_digest: bytes | None = (
            _sha256_digest(settings.lab_admin_token.get_secret_value())
            if settings.lab_admin_token is not None
            else None
        )
        self._viewer_digest: bytes | None = (
            _sha256_digest(settings.lab_viewer_token.get_secret_value())
            if settings.lab_viewer_token is not None
            else None
        )

    @property
    def auth_enabled(self) -> bool:
        """True when either LAB_ADMIN_TOKEN or LAB_VIEWER_TOKEN is configured."""
        return self._admin_digest is not None or self._viewer_digest is not None

    def authenticate(self, authorization: str | None) -> LabPrincipal:
        """Validate a Bearer credential and return its LabPrincipal, or raise HTTP 401."""
        token = _extract_bearer_token(authorization)
        if token is None:
            raise HTTPException(
                status_code=401,
                detail="Missing or malformed Authorization: Bearer token.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        candidate_digest = _sha256_digest(token)
        if self._admin_digest is not None and hmac.compare_digest(
            candidate_digest, self._admin_digest
        ):
            return LabPrincipal(subject="lab-admin", role="admin", auth_configured=True)

        if self._viewer_digest is not None and hmac.compare_digest(
            candidate_digest, self._viewer_digest
        ):
            return LabPrincipal(subject="lab-viewer", role="viewer", auth_configured=True)

        raise HTTPException(
            status_code=401,
            detail="Invalid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    def authorize_control(self, authorization: str | None) -> LabPrincipal | None:
        """Protect lab control endpoints (/profile, /reset, /hitl/approve, /scenarios/*/run)."""
        if not self.auth_enabled:
            return None
        principal = self.authenticate(authorization)
        if principal.role != "admin":
            raise HTTPException(
                status_code=403,
                detail="Admin role (LAB_ADMIN_TOKEN) is required for lab control endpoints.",
            )
        return principal

    def authorize_viewer(self, authorization: str | None) -> LabPrincipal | None:
        """Authorize read-only lab endpoints (/scenarios, /compare, /profile GET)."""
        if not self.auth_enabled:
            return None
        return self.authenticate(authorization)

    def authorize_target(
        self,
        authorization: str | None,
        *,
        is_vulnerable_mode: bool,
    ) -> LabPrincipal | None:
        """Authorize target endpoints (/mcp/call) while preserving intentional vulnerable access."""
        if not self.auth_enabled:
            return None
        # Deliberate exception: in vulnerable mode, target endpoints remain open for attack demos
        # while control endpoints (/profile, /reset) stay strictly behind LAB_ADMIN_TOKEN.
        if is_vulnerable_mode:
            return self.authenticate(authorization) if authorization else None
        principal = self.authenticate(authorization)
        if principal.role != "admin":
            raise HTTPException(
                status_code=403,
                detail="Viewer role is read-only; admin token required to invoke MCP tools.",
            )
        return principal
