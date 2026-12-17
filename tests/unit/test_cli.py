"""Unit tests for the vuln-agent CLI."""

import json
from pathlib import Path

import pytest

from vulnerable_enterprise_agent import __version__
from vulnerable_enterprise_agent.cli import main
from vulnerable_enterprise_agent.config import get_settings


@pytest.fixture(autouse=True)
def clean_cli_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Isolate CLI tests from local .env files and cached settings."""
    monkeypatch.chdir(tmp_path)
    for key in ("SECURITY_MODE", "LLM_PROVIDER", "ANTHROPIC_API_KEY", "API_HOST"):
        monkeypatch.delenv(key, raising=False)
    get_settings.cache_clear()


def test_cli_list_outputs_table_and_filtered_json(
    capsys: pytest.CaptureFixture[str],
) -> None:
    table_code = main(["list"])
    table_out = capsys.readouterr().out
    assert table_code == 0
    assert "Vulnerable Enterprise Agent Catalog (10 scenarios)" in table_out
    assert "S01" in table_out
    assert "MCP09" in table_out
    assert "S10" in table_out

    json_code = main(["list", "--severity", "critical", "--json"])
    json_out = capsys.readouterr().out
    assert json_code == 0
    payload = json.loads(json_out)
    assert len(payload) > 0
    assert all(item["severity"] == "critical" for item in payload)


def test_cli_show_outputs_detail_text_and_json(
    capsys: pytest.CaptureFixture[str],
) -> None:
    text_code = main(["show", "S02"])
    text_out = capsys.readouterr().out
    assert text_code == 0
    assert "S02: MCP Tool Poisoning & Shadow MCP Server" in text_out
    assert "enforce_mcp_allowlist_and_poison_scan" in text_out
    assert "MCP09" in text_out

    json_code = main(["show", "S09", "--json"])
    json_out = json.loads(capsys.readouterr().out)
    assert json_code == 0
    assert json_out["scenario_id"] == "S09"
    assert json_out["defense_flag"] == "redact_spanish_pii"


def test_cli_attack_runs_exploit_in_vulnerable_and_hardened_modes(
    capsys: pytest.CaptureFixture[str],
) -> None:
    vuln_code = main(["attack", "S02", "--mode", "vulnerable"])
    vuln_out = capsys.readouterr().out
    assert vuln_code == 0
    assert "[EXPLOITED] S02:" in vuln_out

    hard_code = main(["attack", "S02", "--mode", "hardened", "--json"])
    hard_payload = json.loads(capsys.readouterr().out)
    assert hard_code == 0
    assert hard_payload["scenario_id"] == "S02"
    assert hard_payload["status"] == "BLOCKED"
    assert hard_payload["mitigating_control"] is not None


def test_cli_check_config_supports_mode_override_and_handles_errors(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ok_code = main(["--check-config", "--mode", "hardened"])
    ok_out = json.loads(capsys.readouterr().out)
    assert ok_code == 0
    assert ok_out["security_mode"] == "hardened"
    assert ok_out["defenses_enabled"] == "10/10"

    monkeypatch.setenv("API_HOST", "0.0.0.0")
    get_settings.cache_clear()
    err_code = main(["--check-config"])
    err_out = capsys.readouterr().out
    assert err_code == 1
    assert "ALLOW_REMOTE=true" in err_out


def test_cli_version_and_default_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0
    assert __version__ in capsys.readouterr().out

    help_code = main([])
    assert help_code == 0
    assert "usage: vuln-agent" in capsys.readouterr().out
