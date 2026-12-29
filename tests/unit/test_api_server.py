"""Unit tests for the vuln-agent-api server entrypoint and localhost binding safety."""

from pathlib import Path
from typing import Any

import pytest
import uvicorn

from vulnerable_enterprise_agent import __version__
from vulnerable_enterprise_agent.api import server as server_module


@pytest.fixture(autouse=True)
def clean_api_server_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Isolate API server CLI tests from local .env files."""
    monkeypatch.chdir(tmp_path)
    for key in (
        "SECURITY_MODE",
        "API_HOST",
        "API_PORT",
        "ALLOW_REMOTE",
        "LAB_ADMIN_TOKEN",
        "LAB_VIEWER_TOKEN",
    ):
        monkeypatch.delenv(key, raising=False)


def test_api_server_refuses_non_loopback_without_allow_remote_or_admin_token(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = server_module.main(["--host", "0.0.0.0"])
    out = capsys.readouterr().out
    assert code == 1
    assert "ALLOW_REMOTE=true" in out

    code_no_token = server_module.main(["--host", "0.0.0.0", "--allow-remote"])
    out_no_token = capsys.readouterr().out
    assert code_no_token == 1
    assert "LAB_ADMIN_TOKEN" in out_no_token


def test_api_server_launches_uvicorn_with_validated_settings(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    recorded: dict[str, Any] = {}

    def fake_uvicorn_run(app: Any, *, host: str, port: int, log_level: str) -> None:
        recorded["app"] = app
        recorded["host"] = host
        recorded["port"] = port
        recorded["log_level"] = log_level
        app.state.sandbox.close()

    monkeypatch.setattr(uvicorn, "run", fake_uvicorn_run)

    code = server_module.main(
        [
            "--mode",
            "hardened",
            "--host",
            "0.0.0.0",
            "--port",
            "8002",
            "--allow-remote",
            "--admin-token",
            "lab-admin-cli-secret-9999",
        ]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert recorded["host"] == "0.0.0.0"
    assert recorded["port"] == 8002
    assert recorded["app"].state.sandbox.settings.security_mode == "hardened"
    assert "mode=hardened" in out
    assert "defenses=15/15" in out
    assert "auth=enabled" in out
    assert "lab-admin-cli-secret-9999" not in out
    assert "INTENTIONALLY VULNERABLE" not in out

    # Vulnerable mode emits an explicit startup safety warning.
    vuln_code = server_module.main(["--mode", "vulnerable", "--port", "8001"])
    vuln_out = capsys.readouterr().out
    assert vuln_code == 0
    assert "WARNING: Running in INTENTIONALLY VULNERABLE" in vuln_out


def test_api_server_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        server_module.main(["--version"])
    assert exc_info.value.code == 0
    assert __version__ in capsys.readouterr().out
