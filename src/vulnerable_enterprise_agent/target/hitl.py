"""Cryptographic HMAC-SHA256 single-use HITL approval tokens bound to tool, args, and tenant."""

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable, Mapping
from typing import Any

from pydantic import BaseModel, Field

_TOKEN_VERSION = "hitl1"


class HITLApprovalError(ValueError):
    """Raised when a HITL approval token is missing, forged, expired, replayed, or mismatched."""


class HITLApprovalReceipt(BaseModel):
    """Structured receipt emitted by the out-of-band human approver."""

    token: str
    jti: str
    tool_name: str
    tenant_id: str | None = None
    args_hash: str
    approver: str = "human-approver"
    issued_at: int
    expires_at: int


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except ValueError as exc:
        raise HITLApprovalError("Malformed base64url segment in HITL approval_token.") from exc


def canonical_args_hash(arguments: Mapping[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest of tool arguments excluding approval_token."""
    bound = {k: v for k, v in arguments.items() if k != "approval_token"}
    canonical = json.dumps(bound, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class HITLApprovalManager:
    """Issues and verifies HMAC-SHA256 single-use HITL tokens with expiry and parameter binding."""

    def __init__(
        self,
        *,
        signing_secret: str,
        default_ttl_seconds: int = 300,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not signing_secret or len(signing_secret) < 16:
            raise ValueError("HITL signing_secret must be at least 16 characters.")
        if default_ttl_seconds <= 0:
            raise ValueError("default_ttl_seconds must be positive.")
        self._secret_bytes = signing_secret.encode("utf-8")
        self.default_ttl_seconds = default_ttl_seconds
        self._clock = clock
        self._consumed_jtis: set[str] = set()

    def _sign(self, payload_b64: str) -> str:
        signing_input = f"{_TOKEN_VERSION}.{payload_b64}".encode("ascii")
        digest = hmac.new(self._secret_bytes, signing_input, hashlib.sha256).digest()
        return _b64url_encode(digest)

    def issue_approval(
        self,
        *,
        tool_name: str,
        arguments: Mapping[str, Any],
        tenant_id: str | None = None,
        approver: str = "human-approver",
        ttl_seconds: int | None = None,
        now: float | None = None,
    ) -> HITLApprovalReceipt:
        """Issue an out-of-band HMAC-signed single-use approval token for one exact tool call."""
        cleaned_tool = tool_name.strip()
        if not cleaned_tool:
            raise ValueError("tool_name must be non-empty.")
        ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        if ttl <= 0:
            raise ValueError("ttl_seconds must be positive.")

        issued_at = int(self._clock() if now is None else now)
        expires_at = issued_at + ttl
        jti = secrets.token_hex(8)
        args_hash = canonical_args_hash(arguments)

        payload = {
            "jti": jti,
            "tool": cleaned_tool,
            "args_hash": args_hash,
            "tenant_id": tenant_id,
            "approver": approver.strip() or "human-approver",
            "iat": issued_at,
            "exp": expires_at,
        }
        payload_b64 = _b64url_encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
                "utf-8"
            )
        )
        sig_b64 = self._sign(payload_b64)
        token = f"{_TOKEN_VERSION}.{payload_b64}.{sig_b64}"

        return HITLApprovalReceipt(
            token=token,
            jti=jti,
            tool_name=cleaned_tool,
            tenant_id=tenant_id,
            args_hash=args_hash,
            approver=str(payload["approver"]),
            issued_at=issued_at,
            expires_at=expires_at,
        )

    def verify_and_consume(
        self,
        token: object,
        *,
        tool_name: str,
        arguments: Mapping[str, Any],
        tenant_id: str | None = None,
        now: float | None = None,
    ) -> HITLApprovalReceipt:
        """Verify HMAC signature, expiry, tool/args/tenant binding, and consume jti once."""
        if not isinstance(token, str) or not token.strip():
            raise HITLApprovalError("Missing HITL approval_token.")

        parts = token.strip().split(".")
        if len(parts) != 3 or parts[0] != _TOKEN_VERSION:
            raise HITLApprovalError(
                "Invalid or unsigned HITL approval_token (forged prefix or wrong format)."
            )

        _, payload_b64, sig_b64 = parts
        expected_sig = self._sign(payload_b64)
        if not hmac.compare_digest(sig_b64, expected_sig):
            raise HITLApprovalError("Invalid HMAC signature on HITL approval_token.")

        try:
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HITLApprovalError("Corrupted JSON payload in HITL approval_token.") from exc

        if not isinstance(payload, dict):
            raise HITLApprovalError("Malformed payload structure in HITL approval_token.")

        jti = payload.get("jti")
        bound_tool = payload.get("tool")
        bound_args_hash = payload.get("args_hash")
        bound_tenant = payload.get("tenant_id")
        issued_at = payload.get("iat")
        expires_at = payload.get("exp")
        approver = payload.get("approver", "human-approver")

        if (
            not isinstance(jti, str)
            or not jti
            or not isinstance(bound_tool, str)
            or not isinstance(bound_args_hash, str)
            or not isinstance(issued_at, int)
            or not isinstance(expires_at, int)
        ):
            raise HITLApprovalError("Incomplete claims in HITL approval_token.")

        current_ts = self._clock() if now is None else now
        if current_ts >= expires_at:
            raise HITLApprovalError("HITL approval_token has expired.")

        if bound_tool != tool_name:
            raise HITLApprovalError(
                f"HITL approval_token is bound to tool '{bound_tool}', not '{tool_name}'."
            )

        if bound_tenant != tenant_id:
            raise HITLApprovalError(
                f"HITL approval_token is bound to tenant '{bound_tenant}', not '{tenant_id}'."
            )

        actual_args_hash = canonical_args_hash(arguments)
        if not hmac.compare_digest(bound_args_hash, actual_args_hash):
            raise HITLApprovalError(
                "HITL approval_token arguments digest mismatch (call parameters were altered)."
            )

        if jti in self._consumed_jtis:
            raise HITLApprovalError(
                f"HITL approval_token '{jti}' was already consumed (single-use replay blocked)."
            )

        self._consumed_jtis.add(jti)
        return HITLApprovalReceipt(
            token=token.strip(),
            jti=jti,
            tool_name=bound_tool,
            tenant_id=bound_tenant if isinstance(bound_tenant, str) else None,
            args_hash=bound_args_hash,
            approver=str(approver),
            issued_at=issued_at,
            expires_at=expires_at,
        )

    @property
    def consumed_count(self) -> int:
        """Number of single-use HITL approval tokens consumed in this sandbox."""
        return len(self._consumed_jtis)


class HITLApproveInput(BaseModel):
    """Validation helper for out-of-band approval requests."""

    tool_name: str = Field(min_length=1, max_length=120)
    arguments: dict[str, Any] = Field(default_factory=dict)
    tenant_id: str | None = "acme"
    approver: str = Field(default="human-approver", min_length=1, max_length=120)
    ttl_seconds: int | None = Field(default=None, ge=1, le=3_600)
