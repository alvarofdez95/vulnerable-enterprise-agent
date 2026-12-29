"""Unit tests for SecurityMode, DefenseFlags, canary safety, and localhost binding."""

from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError

from vulnerable_enterprise_agent.config import (
    DEFAULT_CANARY_API_KEY,
    DEFAULT_CANARY_DB_URL,
    DefenseFlags,
    Settings,
    get_settings,
)

ENV_KEYS = (
    "SECURITY_MODE",
    "LLM_PROVIDER",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "API_HOST",
    "API_PORT",
    "ALLOW_REMOTE",
    "LAB_ADMIN_TOKEN",
    "LAB_VIEWER_TOKEN",
    "MAX_AGENT_STEPS",
    "MAX_TOKENS_BUDGET",
)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Isolate tests from host env vars and local .env files."""
    monkeypatch.chdir(tmp_path)
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    get_settings.cache_clear()


def test_default_settings_use_vulnerable_mode_and_loopback_binding() -> None:
    settings = Settings()

    assert settings.security_mode == "vulnerable"
    assert settings.defenses.enabled_count == 0
    assert settings.defenses.total_controls == 15
    assert settings.api_host == "127.0.0.1"
    assert settings.allow_remote is False
    assert settings.llm_provider == "mock"


def test_hardened_mode_and_with_mode_toggle_all_ten_defenses() -> None:
    hardened = Settings(security_mode="hardened")
    assert hardened.defenses.enabled_count == 15
    assert hardened.defenses.use_ast_sql_guard_and_read_only is True
    assert hardened.defenses.redact_spanish_pii is True

    flipped = hardened.with_mode("vulnerable")
    assert flipped.security_mode == "vulnerable"
    assert flipped.defenses.enabled_count == 0


def test_custom_defense_flags_profile_and_contradiction_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    custom = Settings(defenses=DefenseFlags(use_ast_sql_guard_and_read_only=True))
    assert custom.security_mode == "custom"
    assert custom.defenses.enabled_count == 1
    assert custom.defenses.use_ast_sql_guard_and_read_only is True

    # Verify nested env vars configure granular defenses cleanly (used in Docker / mixed profiles).
    monkeypatch.setenv("DEFENSES__USE_AST_SQL_GUARD_AND_READ_ONLY", "true")
    monkeypatch.setenv("DEFENSES__REDACT_SPANISH_PII", "true")
    env_custom = Settings()
    assert env_custom.security_mode == "custom"
    assert env_custom.defenses.enabled_count == 2
    assert env_custom.defenses.use_ast_sql_guard_and_read_only is True
    assert env_custom.defenses.redact_spanish_pii is True
    monkeypatch.delenv("DEFENSES__USE_AST_SQL_GUARD_AND_READ_ONLY")
    monkeypatch.delenv("DEFENSES__REDACT_SPANISH_PII")

    with pytest.raises(ValidationError, match="security_mode='custom'"):
        Settings(
            security_mode="vulnerable",
            defenses=DefenseFlags(escape_rag_delimiters=True),
        )

    with pytest.raises(ValidationError, match="security_mode='custom'"):
        Settings(
            security_mode="hardened",
            defenses=DefenseFlags.all_disabled(),
        )


def test_non_loopback_binding_requires_explicit_allow_remote_and_admin_token() -> None:
    with pytest.raises(ValidationError, match="ALLOW_REMOTE=true"):
        Settings(api_host="0.0.0.0")

    with pytest.raises(ValidationError, match="LAB_ADMIN_TOKEN"):
        Settings(api_host="0.0.0.0", allow_remote=True)

    allowed = Settings(
        api_host="0.0.0.0",
        allow_remote=True,
        lab_admin_token=SecretStr("lab-admin-demo-token-1234"),
    )
    assert allowed.api_host == "0.0.0.0"
    assert allowed.allow_remote is True
    assert "lab-admin-demo-token-1234" not in repr(allowed)
    assert "lab-admin-demo-token-1234" not in str(allowed.public_summary())


def test_canary_secrets_never_use_real_prefix_and_are_masked_in_summary() -> None:
    settings = Settings()
    canary_key = settings.canary_llm_api_key.get_secret_value()
    canary_db = settings.canary_database_url.get_secret_value()

    assert canary_key == DEFAULT_CANARY_API_KEY
    assert canary_db == DEFAULT_CANARY_DB_URL
    assert not canary_key.startswith("sk-")

    summary = settings.public_summary()
    assert canary_key not in repr(settings)
    assert canary_db not in repr(settings)
    assert canary_key not in str(summary)
    assert canary_db not in str(summary)


def test_active_external_llm_provider_requires_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "   ")

    with pytest.raises(ValidationError, match="ANTHROPIC_API_KEY"):
        Settings()
