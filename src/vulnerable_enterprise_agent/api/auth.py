"""Optional Bearer token authentication, roles (admin/viewer/tenant), and principal scoping."""

import hashlib
import hmac
import json
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict

from vulnerable_enterprise_agent.config import Settings

LabRole = Literal["admin", "viewer", "tenant"]


class LabPrincipal(BaseModel):
    """Immutable authenticated caller identity for the lab API."""

    model_config = ConfigDict(frozen=True)

    subject: str
    role: LabRole
    tenant_id: str | None = None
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


def _parse_tenant_tokens(raw_json: str | None) -> list[tuple[bytes, str]]:
    if not raw_json or not raw_json.strip():
        return []
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "LAB_TENANT_TOKENS must be valid JSON mapping token -> tenant_id."
        ) from exc
    if not isinstance(parsed, dict):
        raise ValueError("LAB_TENANT_TOKENS must be a JSON object mapping token -> tenant_id.")
    entries: list[tuple[bytes, str]] = []
    for raw_token, tenant_id in parsed.items():
        if not isinstance(raw_token, str) or not raw_token.strip():
            raise ValueError("LAB_TENANT_TOKENS keys must be non-empty token strings.")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("LAB_TENANT_TOKENS values must be non-empty tenant_id strings.")
        entries.append((_sha256_digest(raw_token.strip()), tenant_id.strip()))
    return entries


class LabAuthenticator:
    """Enforces optional Bearer token auth with admin, viewer, and tenant-bound principals."""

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
        self._tenant_digests: tuple[tuple[bytes, str], ...] = tuple(
            _parse_tenant_tokens(
                settings.lab_tenant_tokens.get_secret_value()
                if settings.lab_tenant_tokens is not None
                else None
            )
        )

    @property
    def auth_enabled(self) -> bool:
        """True when any admin, viewer, or tenant Bearer token is configured."""
        return (
            self._admin_digest is not None
            or self._viewer_digest is not None
            or bool(self._tenant_digests)
        )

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
            return LabPrincipal(
                subject="lab-admin",
                role="admin",
                tenant_id=None,
                auth_configured=True,
            )

        if self._viewer_digest is not None and hmac.compare_digest(
            candidate_digest, self._viewer_digest
        ):
            return LabPrincipal(
                subject="lab-viewer",
                role="viewer",
                tenant_id=None,
                auth_configured=True,
            )

        for tenant_digest, tenant_id in self._tenant_digests:
            if hmac.compare_digest(candidate_digest, tenant_digest):
                return LabPrincipal(
                    subject=f"tenant:{tenant_id}",
                    role="tenant",
                    tenant_id=tenant_id,
                    auth_configured=True,
                )

        raise HTTPException(
            status_code=401,
            detail="Invalid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    def authenticate_optional(self, authorization: str | None) -> LabPrincipal | None:
        """Authenticate when auth is enabled or a Bearer header is supplied, else return None."""
        if not authorization:
            return None
        if not self.auth_enabled:
            return None
        return self.authenticate(authorization)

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
        if principal.role == "viewer":
            raise HTTPException(
                status_code=403,
                detail="Viewer role is read-only; admin or tenant token required for MCP calls.",
            )
        return principal

    def resolve_principal_tenant(
        self,
        principal: LabPrincipal | None,
        *,
        default_tenant: str,
    ) -> str | None:
        """Derive authoritative tenant_id from authenticated principal (or default session)."""
        if principal is None:
            return default_tenant
        if principal.role == "tenant":
            return principal.tenant_id
        if principal.role == "admin":
            return None
        return default_tenant


def enforce_principal_tenant(
    *,
    principal_tenant: str | None,
    requested_tenant: str | None,
    enforce_isolation: bool,
) -> str | None:
    """Enforce principal-bound tenant scoping in hardened mode; trust parameter in vulnerable."""
    if not enforce_isolation:
        return requested_tenant
    if principal_tenant is None:
        return requested_tenant
    if requested_tenant is not None and requested_tenant != principal_tenant:
        raise HTTPException(
            status_code=403,
            detail=(
                f"Cross-tenant spoofing blocked: authenticated principal tenant is "
                f"'{principal_tenant}', requested '{requested_tenant}'."
            ),
        )
    return principal_tenant
