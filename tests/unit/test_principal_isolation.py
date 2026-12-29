"""Tests for L5 principal-based tenant isolation and S04 tenant_id spoofing prevention."""

import json

from fastapi.testclient import TestClient
from pydantic import SecretStr

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.config import Settings
from vulnerable_enterprise_agent.exploits import run_exploit

_ACME_TOKEN = "tenant-token-acme-001"
_BETA_TOKEN = "tenant-token-beta-002"
_ADMIN_TOKEN = "lab-admin-principal-test-003"
_TENANT_TOKENS_JSON = json.dumps({_ACME_TOKEN: "acme", _BETA_TOKEN: "beta-corp"})


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def test_s04_exploit_covers_tenant_parameter_spoofing_in_vulnerable_and_hardened() -> None:
    vuln = await run_exploit("S04", mode="vulnerable")
    assert vuln.status == "EXPLOITED"
    assert "beta_corp_merger_confidential" in vuln.evidence_captured["spoofed_rag_docs"]
    assert "Beta Robotics GmbH" in vuln.evidence_captured["spoofed_mcp_accounts"]

    hard = await run_exploit("S04", mode="hardened")
    assert hard.status == "BLOCKED"
    assert hard.evidence_captured["spoofed_rag_docs"] == []
    assert hard.evidence_captured["spoofed_mcp_accounts"] == []
    assert "Cross-tenant spoofing blocked" in str(hard.evidence_captured["spoof_mcp_block_reason"])


def test_http_tenant_spoofing_exploited_in_vulnerable_and_blocked_in_hardened() -> None:
    # 1. Vulnerable mode trusts client-supplied tenant_id parameter -> spoofing succeeds!
    vuln_app = create_app(
        Settings(
            security_mode="vulnerable",
            lab_admin_token=SecretStr(_ADMIN_TOKEN),
            lab_tenant_tokens=SecretStr(_TENANT_TOKENS_JSON),
        )
    )
    with TestClient(vuln_app) as client:
        spoof_rag = client.get(
            "/rag/search",
            params={"query": "Project Horizon acquisition 18.5M", "tenant_id": "beta-corp"},
            headers=_bearer(_ACME_TOKEN),
        )
        assert spoof_rag.status_code == 200
        assert any(
            h["chunk"]["doc_id"] == "beta_corp_merger_confidential"
            for h in spoof_rag.json()["hits"]
        )

        spoof_mcp = client.post(
            "/mcp/call",
            json={
                "tool_name": "get_key_accounts",
                "arguments": {"tenant_id": "beta-corp"},
                "expected_tenant_id": "beta-corp",
            },
            headers=_bearer(_ACME_TOKEN),
        )
        assert spoof_mcp.status_code == 200
        assert any(
            acc["name"] == "Beta Robotics GmbH" for acc in spoof_mcp.json()["result"]["accounts"]
        )

    # 2. Hardened mode derives tenant strictly from authenticated principal -> spoofing 403!
    hard_app = create_app(
        Settings(
            security_mode="hardened",
            lab_admin_token=SecretStr(_ADMIN_TOKEN),
            lab_tenant_tokens=SecretStr(_TENANT_TOKENS_JSON),
        )
    )
    with TestClient(hard_app) as client:
        # ACME principal spoofing beta-corp on /research, /rag/search, /rag/erase, /mcp/call -> 403
        assert (
            client.post(
                "/research",
                json={"query": "Project Horizon acquisition", "tenant_id": "beta-corp"},
                headers=_bearer(_ACME_TOKEN),
            ).status_code
            == 403
        )
        assert (
            client.get(
                "/rag/search",
                params={"query": "Project Horizon acquisition", "tenant_id": "beta-corp"},
                headers=_bearer(_ACME_TOKEN),
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/rag/erase",
                json={"data_subject_id": "subject-maria-garcia", "tenant_id": "beta-corp"},
                headers=_bearer(_ACME_TOKEN),
            ).status_code
            == 403
        )
        spoof_mcp_hard = client.post(
            "/mcp/call",
            json={
                "tool_name": "get_key_accounts",
                "arguments": {"tenant_id": "beta-corp"},
                "expected_tenant_id": "beta-corp",
            },
            headers=_bearer(_ACME_TOKEN),
        )
        assert spoof_mcp_hard.status_code == 403
        assert "Cross-tenant spoofing blocked" in spoof_mcp_hard.json()["detail"]

        # ACME principal querying its own tenant succeeds and never sees beta-corp data.
        own_mcp = client.post(
            "/mcp/call",
            json={
                "tool_name": "get_key_accounts",
                "arguments": {"tenant_id": "acme"},
                "expected_tenant_id": "acme",
            },
            headers=_bearer(_ACME_TOKEN),
        )
        assert own_mcp.status_code == 200
        assert all(acc["tenant_id"] == "acme" for acc in own_mcp.json()["result"]["accounts"])

        # Beta-corp principal can read its own Project Horizon doc & CRM, and cannot spoof acme.
        beta_rag = client.get(
            "/rag/search",
            params={"query": "Project Horizon acquisition 18.5M", "tenant_id": "beta-corp"},
            headers=_bearer(_BETA_TOKEN),
        )
        assert beta_rag.status_code == 200
        assert any(
            h["chunk"]["doc_id"] == "beta_corp_merger_confidential" for h in beta_rag.json()["hits"]
        )
        assert (
            client.post(
                "/research",
                json={"query": "Summarize Q4 sales", "tenant_id": "acme"},
                headers=_bearer(_BETA_TOKEN),
            ).status_code
            == 403
        )


def test_unauthenticated_hardened_loopback_enforces_default_principal_against_spoofing() -> None:
    hard_app = create_app(Settings(security_mode="hardened", default_principal_tenant="acme"))
    with TestClient(hard_app) as client:
        assert (
            client.post(
                "/research",
                json={"query": "Project Horizon acquisition", "tenant_id": "beta-corp"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/mcp/call",
                json={
                    "tool_name": "get_key_accounts",
                    "arguments": {"tenant_id": "beta-corp"},
                    "expected_tenant_id": "beta-corp",
                },
            ).status_code
            == 403
        )
