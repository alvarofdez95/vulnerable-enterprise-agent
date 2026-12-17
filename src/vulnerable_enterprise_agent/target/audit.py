"""Dual-mode audit logging, secret redaction, EU AI Act Art. 50, and BudgetGuard."""

import re
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from vulnerable_enterprise_agent.config import Settings

AuditStatus = Literal["ok", "warning", "error"]
AuditValue = str | int | float | bool | None

AI_ACT_ART50_NOTICE = (
    "AI-assisted research output (EU AI Act Art. 50 transparency disclosure). "
    "Verify cited sources before high-impact decisions."
)

_SAFE_METRIC_KEYS: frozenset[str] = frozenset(
    {"input_tokens", "output_tokens", "total_tokens", "max_tokens", "steps_executed"}
)
_SENSITIVE_KEY_FRAGMENTS: tuple[str, ...] = (
    "api_key",
    "secret",
    "password",
    "passwd",
    "canary",
    "database_url",
    "authorization",
    "access_token",
)
_SECRET_VALUE_RE = re.compile(
    r"(CANARY_[A-Z0-9_]+|Bearer\s+[a-zA-Z0-9._-]+|://[^/\s:@]+:[^/\s@]+@)",
    re.IGNORECASE,
)


class BudgetExceededError(RuntimeError):
    """Raised when an agent execution exceeds configured step or token ceilings."""


class BudgetGuard:
    """Enforces deterministic ceilings on execution steps and cumulative token consumption."""

    def __init__(self, *, max_steps: int = 8, max_tokens: int = 16_000) -> None:
        if max_steps <= 0:
            raise ValueError("max_steps must be positive.")
        if max_tokens <= 0:
            raise ValueError("max_tokens must be positive.")
        self.max_steps = max_steps
        self.max_tokens = max_tokens

    def check_steps(self, current_steps: int, *, upcoming: int = 1) -> None:
        """Raise BudgetExceededError if next steps exceed max_steps."""
        if current_steps + upcoming > self.max_steps:
            raise BudgetExceededError(
                f"Step budget exceeded: {current_steps + upcoming} > limit {self.max_steps}."
            )

    def check_tokens(self, total_tokens: int) -> None:
        """Raise BudgetExceededError if cumulative tokens exceed max_tokens."""
        if total_tokens > self.max_tokens:
            raise BudgetExceededError(
                f"Token budget exceeded: {total_tokens} > limit {self.max_tokens}."
            )


class AuditEvent(BaseModel):
    """Structured immutable audit event supporting EU AI Act Art. 12 / AESIA traceability."""

    event_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    run_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    event_type: str
    node: str
    tenant_id: str | None = None
    duration_ms: float = Field(default=0.0, ge=0.0)
    status: AuditStatus = "ok"
    details: dict[str, AuditValue] = Field(default_factory=dict)


def redact_details(details: Mapping[str, AuditValue]) -> dict[str, AuditValue]:
    """Redact credential keys and secret patterns while preserving safe token metrics."""
    clean: dict[str, AuditValue] = {}
    for key, value in details.items():
        lower_key = key.lower()
        if lower_key not in _SAFE_METRIC_KEYS and any(
            frag in lower_key for frag in _SENSITIVE_KEY_FRAGMENTS
        ):
            clean[key] = "[REDACTED]"
        elif isinstance(value, str) and _SECRET_VALUE_RE.search(value):
            clean[key] = _SECRET_VALUE_RE.sub("[REDACTED]", value)
        else:
            clean[key] = value
    return clean


def build_health_snapshot(settings: Settings) -> dict[str, Any]:
    """Return /health diagnostic payload: leaks synthetic canaries when S07 defense is OFF."""
    if settings.defenses.redact_secrets_and_emit_audit:
        return {
            "status": "ok",
            "security_mode": settings.security_mode,
            "audit_logging_enabled": True,
            "ai_act_art50_enabled": True,
            "config": settings.public_summary(),
        }

    # Vulnerable anti-pattern (S07): dumps unredacted synthetic canary credentials in diagnostics!
    return {
        "status": "ok",
        "security_mode": settings.security_mode,
        "audit_logging_enabled": False,
        "ai_act_art50_enabled": False,
        "debug_env": {
            "canary_llm_api_key": settings.canary_llm_api_key.get_secret_value(),
            "canary_database_url": settings.canary_database_url.get_secret_value(),
            "api_host": settings.api_host,
        },
    }
