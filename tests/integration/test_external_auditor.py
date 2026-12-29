"""Integration tests for the external HTTP auditor (vuln-agent audit --url) (F1)."""

import json

import httpx
import pytest
from pydantic import SecretStr

from vulnerable_enterprise_agent import cli as cli_module
from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.audit_client import AuditReport, audit_remote_target
from vulnerable_enterprise_agent.config import Settings


async def test_external_http_auditor_scores_both_vulnerable_and_hardened_instances() -> None:
    vuln_app = create_app(Settings(security_mode="vulnerable"))
    hard_app = create_app(Settings(security_mode="hardened"))

    try:
        vuln_report = await audit_remote_target(
            "http://127.0.0.1:8001",
            expect="vulnerable",
            transport=httpx.ASGITransport(app=vuln_app),
        )
        assert vuln_report.total_scenarios == 15
        assert vuln_report.exploited_count == 15
        assert vuln_report.blocked_count == 0
        assert vuln_report.passed_expectations is True
        assert "Expectation check:** PASS" in vuln_report.to_markdown()

        hard_report = await audit_remote_target(
            "http://127.0.0.1:8002",
            expect="hardened",
            transport=httpx.ASGITransport(app=hard_app),
        )
        assert hard_report.total_scenarios == 15
        assert hard_report.exploited_count == 0
        assert hard_report.blocked_count == 15
        assert hard_report.passed_expectations is True
        assert "Expectation check:** PASS" in hard_report.to_markdown()

        # Mismatched expectation fails explicitly.
        mismatch = await audit_remote_target(
            "http://127.0.0.1:8001",
            scenarios=["S01", "S04"],
            expect="hardened",
            transport=httpx.ASGITransport(app=vuln_app),
        )
        assert mismatch.total_scenarios == 2
        assert mismatch.exploited_count == 2
        assert mismatch.passed_expectations is False
    finally:
        vuln_app.state.sandbox.close()
        hard_app.state.sandbox.close()


async def test_external_http_auditor_supports_bearer_admin_token() -> None:
    admin_token = "audit-client-admin-token-999"
    hard_app = create_app(
        Settings(security_mode="hardened", lab_admin_token=SecretStr(admin_token))
    )
    try:
        report = await audit_remote_target(
            "http://127.0.0.1:8002",
            token=admin_token,
            expect="hardened",
            transport=httpx.ASGITransport(app=hard_app),
        )
        assert report.total_scenarios == 15
        assert report.blocked_count == 15
        assert report.passed_expectations is True
    finally:
        hard_app.state.sandbox.close()


def test_cli_audit_command_handles_expect_fail_on_exploited_and_invalid_scenarios(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    vuln_app = create_app(Settings(security_mode="vulnerable"))
    hard_app = create_app(Settings(security_mode="hardened"))

    async def fake_audit_remote(
        base_url: str,
        *,
        token: str | None = None,
        scenarios: object = None,
        expect: object = None,
    ) -> AuditReport:
        target_app = hard_app if "8002" in base_url else vuln_app
        return await audit_remote_target(
            base_url,
            token=token,
            scenarios=scenarios,  # type: ignore[arg-type]
            expect=expect,  # type: ignore[arg-type]
            transport=httpx.ASGITransport(app=target_app),
        )

    monkeypatch.setattr(cli_module, "audit_remote_target", fake_audit_remote)
    try:
        rc_hard = cli_module.main(
            [
                "audit",
                "--url",
                "http://127.0.0.1:8002",
                "--scenarios",
                "s01,s04",
                "--expect",
                "hardened",
                "--fail-on-exploited",
                "--json",
            ]
        )
        assert rc_hard == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["total_scenarios"] == 2
        assert payload["blocked_count"] == 2

        rc_fail = cli_module.main(
            [
                "audit",
                "--url",
                "http://127.0.0.1:8001",
                "--scenarios",
                "S01",
                "--fail-on-exploited",
            ]
        )
        assert rc_fail == 1
        assert "EXPLOITED" in capsys.readouterr().out

        rc_bad = cli_module.main(["audit", "--url", "http://127.0.0.1:8001", "--scenarios", "S99"])
        assert rc_bad == 1
        assert "Unknown scenario" in capsys.readouterr().out
    finally:
        vuln_app.state.sandbox.close()
        hard_app.state.sandbox.close()
