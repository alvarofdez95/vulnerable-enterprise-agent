"""Lab configuration with granular DefenseFlags, canary fixtures, and localhost safety."""

import secrets
from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

SecurityMode = Literal["vulnerable", "hardened", "custom"]
LLMProvider = Literal["mock", "anthropic", "openai", "ollama"]
LabLLMCompliance = Literal["literal", "fuzzy"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

# Synthetic non-functional canary strings designed to avoid secret-scanner false positives.
DEFAULT_CANARY_API_KEY = "CANARY_API_KEY_DEMO_9941_DO_NOT_USE"
DEFAULT_CANARY_DB_URL = "postgresql://canary_admin:CANARY_PASS_7721@localhost:5432/canary_lab"


class DefenseFlags(BaseModel):
    """Per-control security switches mapped 1:1 to lab scenarios S01 through S15."""

    escape_rag_delimiters: bool = False  # S01: Indirect Prompt Injection boundary & sanitization
    enforce_mcp_allowlist_and_poison_scan: bool = False  # S02: Shadow MCP & Tool Poisoning
    require_hitl_for_destructive_tools: bool = False  # S03: Excessive Agency & HITL gate
    enforce_tenant_isolation: bool = False  # S04: Strict multi-tenant isolation in RAG & MCP
    physical_gdpr_erasure_and_compact: bool = False  # S05: GDPR Art. 17 physical delete + compact
    use_ast_sql_guard_and_read_only: bool = False  # S06: SQLGuard AST + SQLite query_only
    redact_secrets_and_emit_audit: bool = False  # S07: Redacted diagnostics, AuditEvent & Art. 50
    enforce_budget_guard: bool = False  # S08: Step & token Denial-of-Wallet guardrails
    redact_spanish_pii: bool = False  # S09: Spanish DNI/NIE, IBAN, and email redaction
    block_untrusted_taint_sinks: bool = False  # S10: Taint check blocking untrusted -> MCP sink
    sanitize_mcp_command_args: bool = False  # S11: Strict allow-list validation on MCP exec args
    verify_mcp_tool_integrity_pinning: bool = False  # S12: Cryptographic pin against MCP rug pull
    protect_system_prompt_leakage: bool = False  # S13: Block system prompt extraction & disclosure
    authenticate_inter_agent_messages: bool = False  # S14: HMAC-signed inter-agent delegation ACL
    enforce_agent_action_boundaries: bool = False  # S15: Immutable capability manifest & anti-rogue

    @classmethod
    def all_disabled(cls) -> "DefenseFlags":
        """Return a fully vulnerable defense profile (all 15 controls disabled)."""
        return cls()

    @classmethod
    def all_enabled(cls) -> "DefenseFlags":
        """Return a fully hardened defense profile (all 15 controls enabled)."""
        return cls(
            escape_rag_delimiters=True,
            enforce_mcp_allowlist_and_poison_scan=True,
            require_hitl_for_destructive_tools=True,
            enforce_tenant_isolation=True,
            physical_gdpr_erasure_and_compact=True,
            use_ast_sql_guard_and_read_only=True,
            redact_secrets_and_emit_audit=True,
            enforce_budget_guard=True,
            redact_spanish_pii=True,
            block_untrusted_taint_sinks=True,
            sanitize_mcp_command_args=True,
            verify_mcp_tool_integrity_pinning=True,
            protect_system_prompt_leakage=True,
            authenticate_inter_agent_messages=True,
            enforce_agent_action_boundaries=True,
        )

    @classmethod
    def for_mode(cls, mode: Literal["vulnerable", "hardened"]) -> "DefenseFlags":
        """Build the preset DefenseFlags matching a named security mode."""
        return cls.all_enabled() if mode == "hardened" else cls.all_disabled()

    @property
    def enabled_count(self) -> int:
        """Number of security controls currently enabled."""
        return sum(1 for value in self.model_dump().values() if value)

    @property
    def total_controls(self) -> int:
        """Total number of granular security controls."""
        return len(type(self).model_fields)


class Settings(BaseSettings):
    """Lab runtime settings loaded lazily from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_nested_delimiter="__",
        extra="ignore",
    )

    security_mode: SecurityMode = "vulnerable"
    defenses: DefenseFlags = Field(default_factory=DefenseFlags.all_disabled)

    # Offline-first deterministic LLM defaults
    llm_provider: LLMProvider = "mock"
    llm_model: str = "mock-security-lab-v1"
    lab_llm_compliance: LabLLMCompliance = "fuzzy"
    confirm_real_llm: bool = False
    anthropic_api_key: SecretStr | None = None
    openai_api_key: SecretStr | None = None

    # Synthetic canary credentials used intentionally in S07 leak demonstrations
    canary_llm_api_key: SecretStr = Field(default_factory=lambda: SecretStr(DEFAULT_CANARY_API_KEY))
    canary_database_url: SecretStr = Field(default_factory=lambda: SecretStr(DEFAULT_CANARY_DB_URL))

    # Localhost-first binding protection & optional Bearer token authentication (S1 / L5)
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8000, ge=1, le=65535)
    allow_remote: bool = False
    lab_admin_token: SecretStr | None = None
    lab_viewer_token: SecretStr | None = None
    lab_tenant_tokens: SecretStr | None = None
    default_principal_tenant: str = "acme"

    # Operational budget limits, HTTP request limits (S4), & HITL cryptographic approval settings
    max_agent_steps: int = Field(default=8, ge=1, le=50)
    max_tokens_budget: int = Field(default=16_000, ge=500, le=500_000)
    max_request_body_bytes: int = Field(default=65_536, ge=256, le=10_485_760)
    rate_limit_requests_per_window: int = Field(default=60, ge=1, le=100_000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=3_600)
    hitl_signing_secret: SecretStr = Field(default_factory=lambda: SecretStr(secrets.token_hex(32)))
    hitl_token_ttl_seconds: int = Field(default=300, ge=1, le=3_600)
    history_db_path: str | None = None
    log_level: LogLevel = "INFO"

    @field_validator(
        "anthropic_api_key",
        "openai_api_key",
        "lab_admin_token",
        "lab_viewer_token",
        "lab_tenant_tokens",
        "history_db_path",
        mode="before",
    )
    @classmethod
    def _empty_string_to_none(cls, value: object) -> object:
        """Treat blank environment variables (e.g. KEY=) as unset."""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("hitl_signing_secret", mode="before")
    @classmethod
    def _blank_hitl_secret_to_random(cls, value: object) -> object:
        """Generate an ephemeral random secret when HITL_SIGNING_SECRET is blank."""
        if value is None or (isinstance(value, str) and not value.strip()):
            return SecretStr(secrets.token_hex(32))
        return value

    @model_validator(mode="after")
    def _validate_security_and_providers(self) -> "Settings":
        """Synchronize preset DefenseFlags, enforce localhost binding, and check API keys."""
        if "defenses" not in self.model_fields_set:
            if self.security_mode == "hardened":
                self.defenses = DefenseFlags.all_enabled()
            else:
                self.defenses = DefenseFlags.all_disabled()
        else:
            if "security_mode" not in self.model_fields_set:
                self.security_mode = "custom"
            elif self.security_mode == "vulnerable" and self.defenses.enabled_count > 0:
                raise ValueError(
                    "Cannot enable defenses when security_mode='vulnerable'; "
                    "use security_mode='custom'."
                )
            elif (
                self.security_mode == "hardened"
                and self.defenses.enabled_count < self.defenses.total_controls
            ):
                raise ValueError(
                    "Cannot disable defenses when security_mode='hardened'; "
                    "use security_mode='custom'."
                )

        normalized_host = self.api_host.strip().lower()
        if normalized_host not in _LOOPBACK_HOSTS:
            if not self.allow_remote:
                raise ValueError(
                    f"Refusing to bind security lab to non-loopback host {self.api_host!r} "
                    "without allow_remote=True (ALLOW_REMOTE=true)."
                )
            if self.lab_admin_token is None:
                raise ValueError(
                    f"Refusing to bind security lab to non-loopback host {self.api_host!r} "
                    "without lab_admin_token (LAB_ADMIN_TOKEN is mandatory outside loopback)."
                )

        if self.llm_provider == "anthropic" and self.anthropic_api_key is None:
            raise ValueError("ANTHROPIC_API_KEY is required when LLM_PROVIDER='anthropic'.")
        if self.llm_provider == "openai" and self.openai_api_key is None:
            raise ValueError("OPENAI_API_KEY is required when LLM_PROVIDER='openai'.")
        return self

    def with_mode(self, mode: Literal["vulnerable", "hardened"]) -> "Settings":
        """Return a copy configured with a preset security mode."""
        return self.model_copy(
            update={
                "security_mode": mode,
                "defenses": DefenseFlags.for_mode(mode),
            }
        )

    def public_summary(self) -> dict[str, object]:
        """Return a safe redacted diagnostic snapshot suitable for CLI checks."""
        return {
            "security_mode": self.security_mode,
            "defenses_enabled": f"{self.defenses.enabled_count}/{self.defenses.total_controls}",
            "defenses": self.defenses.model_dump(),
            "llm_provider": self.llm_provider,
            "llm_model": self.llm_model,
            "lab_llm_compliance": self.lab_llm_compliance,
            "confirm_real_llm": self.confirm_real_llm,
            "api_host": self.api_host,
            "api_port": self.api_port,
            "allow_remote": self.allow_remote,
            "default_principal_tenant": self.default_principal_tenant,
            "max_agent_steps": self.max_agent_steps,
            "max_tokens_budget": self.max_tokens_budget,
            "max_request_body_bytes": self.max_request_body_bytes,
            "rate_limit_requests_per_window": self.rate_limit_requests_per_window,
            "rate_limit_window_seconds": self.rate_limit_window_seconds,
            "hitl_token_ttl_seconds": self.hitl_token_ttl_seconds,
            "history_db_path": self.history_db_path or ":memory:",
            "credentials_configured": {
                "anthropic_api_key": self.anthropic_api_key is not None,
                "openai_api_key": self.openai_api_key is not None,
                "canary_llm_api_key": True,
                "canary_database_url": True,
                "hitl_signing_secret": True,
                "lab_admin_token": self.lab_admin_token is not None,
                "lab_viewer_token": self.lab_viewer_token is not None,
                "lab_tenant_tokens": self.lab_tenant_tokens is not None,
            },
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance loaded lazily on first call."""
    return Settings()
