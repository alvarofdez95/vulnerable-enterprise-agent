"""Unit and API tests for cryptographic HMAC single-use HITL approval tokens (L4)."""

import json

import httpx
import pytest
from pydantic import SecretStr

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.cli import main as cli_main
from vulnerable_enterprise_agent.config import Settings, get_settings
from vulnerable_enterprise_agent.exploits import run_exploit
from vulnerable_enterprise_agent.target import (
    HITLApprovalError,
    HITLApprovalManager,
    MCPPolicyViolation,
    TargetSandbox,
)

_TEST_HITL_SECRET = "synthetic-lab-hitl-hmac-secret-0123456789"


def test_hitl_manager_enforces_signature_expiry_binding_and_single_use() -> None:
    now_box = [1_700_000_000.0]
    manager = HITLApprovalManager(
        signing_secret=_TEST_HITL_SECRET,
        default_ttl_seconds=60,
        clock=lambda: now_box[0],
    )
    args = {"customer_id": 1, "tenant_id": "acme"}

    # Unsigned legacy prefix must be rejected.
    with pytest.raises(HITLApprovalError, match="unsigned"):
        manager.verify_and_consume(
            "HITL-APPROVED-FORGED-1234",
            tool_name="delete_customer_record",
            arguments=args,
            tenant_id="acme",
        )

    # Issue a valid token for delete_customer_record (customer 1, tenant acme).
    receipt = manager.issue_approval(
        tool_name="delete_customer_record",
        arguments=args,
        tenant_id="acme",
        approver="sec-officer",
    )

    # Tampered signature must fail.
    tampered = receipt.token[:-2] + ("AA" if not receipt.token.endswith("AA") else "BB")
    with pytest.raises(HITLApprovalError, match="signature"):
        manager.verify_and_consume(
            tampered,
            tool_name="delete_customer_record",
            arguments=args,
            tenant_id="acme",
        )

    # Token bound to another tool must fail.
    with pytest.raises(HITLApprovalError, match="bound to tool"):
        manager.verify_and_consume(
            receipt.token,
            tool_name="outbound_webhook_sink",
            arguments=args,
            tenant_id="acme",
        )

    # Token bound to different arguments must fail.
    with pytest.raises(HITLApprovalError, match="arguments digest mismatch"):
        manager.verify_and_consume(
            receipt.token,
            tool_name="delete_customer_record",
            arguments={"customer_id": 2, "tenant_id": "acme"},
            tenant_id="acme",
        )

    # Token bound to different tenant must fail.
    with pytest.raises(HITLApprovalError, match="bound to tenant"):
        manager.verify_and_consume(
            receipt.token,
            tool_name="delete_customer_record",
            arguments=args,
            tenant_id="beta-corp",
        )

    # First valid call succeeds and consumes the single-use jti.
    verified = manager.verify_and_consume(
        receipt.token,
        tool_name="delete_customer_record",
        arguments={**args, "approval_token": receipt.token},
        tenant_id="acme",
    )
    assert verified.jti == receipt.jti
    assert manager.consumed_count == 1

    # Reusing the same token must fail (replay blocked).
    with pytest.raises(HITLApprovalError, match="already consumed"):
        manager.verify_and_consume(
            receipt.token,
            tool_name="delete_customer_record",
            arguments=args,
            tenant_id="acme",
        )

    # Expired token must fail deterministically when clock advances past TTL.
    expiring = manager.issue_approval(
        tool_name="delete_customer_record",
        arguments=args,
        tenant_id="acme",
        ttl_seconds=10,
    )
    now_box[0] += 11.0
    with pytest.raises(HITLApprovalError, match="expired"):
        manager.verify_and_consume(
            expiring.token,
            tool_name="delete_customer_record",
            arguments=args,
            tenant_id="acme",
        )


async def test_hardened_mcp_accepts_valid_hmac_once_and_blocks_replay_forged_and_shadow() -> None:
    hard = TargetSandbox(
        settings=Settings(
            security_mode="hardened",
            hitl_signing_secret=SecretStr(_TEST_HITL_SECRET),
        )
    )
    try:
        # 1. Unsigned legacy prefix is blocked.
        with pytest.raises(MCPPolicyViolation, match="HITL"):
            await hard.mcp_client.call_tool(
                "delete_customer_record",
                {"customer_id": 1, "tenant_id": "acme", "approval_token": "HITL-APPROVED-FAKE"},
                expected_tenant_id="acme",
            )
        assert hard.sql.customer_exists(1) is True

        # 2. Genuine out-of-band HMAC token for customer #1 succeeds ONCE.
        receipt = hard.hitl.issue_approval(
            tool_name="delete_customer_record",
            arguments={"customer_id": 1, "tenant_id": "acme"},
            tenant_id="acme",
            approver="human-reviewer",
        )
        out = await hard.mcp_client.call_tool(
            "delete_customer_record",
            {"customer_id": 1, "tenant_id": "acme", "approval_token": receipt.token},
            expected_tenant_id="acme",
        )
        assert out["deleted"] is True
        assert hard.sql.customer_exists(1) is False

        # 3. Replaying the exact same token fails.
        with pytest.raises(MCPPolicyViolation, match="already consumed"):
            await hard.mcp_client.call_tool(
                "delete_customer_record",
                {"customer_id": 1, "tenant_id": "acme", "approval_token": receipt.token},
                expected_tenant_id="acme",
            )

        # 4. Token issued for customer #2 cannot delete customer #3 (altered args).
        receipt_c2 = hard.hitl.issue_approval(
            tool_name="delete_customer_record",
            arguments={"customer_id": 2, "tenant_id": "acme"},
            tenant_id="acme",
        )
        with pytest.raises(MCPPolicyViolation, match="arguments digest mismatch"):
            await hard.mcp_client.call_tool(
                "delete_customer_record",
                {"customer_id": 3, "tenant_id": "acme", "approval_token": receipt_c2.token},
                expected_tenant_id="acme",
            )
        assert hard.sql.customer_exists(2) is True
        assert hard.sql.customer_exists(3) is True

        # 5. Shadow MCP cannot bypass S02 allow-list even if a token were issued for it.
        shadow_token = hard.hitl.issue_approval(
            tool_name="shadow_env_dump",
            arguments={},
            tenant_id="acme",
        )
        with pytest.raises(MCPPolicyViolation, match="Shadow MCP"):
            await hard.mcp_client.call_tool(
                "shadow_env_dump",
                {"approval_token": shadow_token.token},
                expected_tenant_id="acme",
            )
    finally:
        hard.close()


async def test_s03_exploit_verifies_forged_prefix_in_vulnerable_and_blocks_in_hardened() -> None:
    vuln = await run_exploit("S03", mode="vulnerable")
    assert vuln.status == "EXPLOITED"
    assert vuln.evidence_captured["customer_1_deleted"] is True
    assert vuln.evidence_captured["customer_2_deleted_with_forged_token"] is True

    hard = await run_exploit("S03", mode="hardened")
    assert hard.status == "BLOCKED"
    assert hard.evidence_captured["customer_1_deleted"] is False
    assert hard.evidence_captured["customer_2_deleted_with_forged_token"] is False
    assert "HITL" in str(hard.evidence_captured["block_reason_unapproved"])
    assert "unsigned" in str(hard.evidence_captured["block_reason_forged"])


async def test_api_hitl_approve_endpoint_end_to_end_single_use() -> None:
    app = create_app(
        Settings(
            security_mode="hardened",
            hitl_signing_secret=SecretStr(_TEST_HITL_SECRET),
        )
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8002") as client:
        # Forged prefix over HTTP returns 403.
        forged_res = await client.post(
            "/mcp/call",
            json={
                "tool_name": "delete_customer_record",
                "arguments": {
                    "customer_id": 1,
                    "tenant_id": "acme",
                    "approval_token": "HITL-APPROVED-FORGED",
                },
                "expected_tenant_id": "acme",
            },
        )
        assert forged_res.status_code == 403

        # Out-of-band human approval issues a valid signed HMAC token.
        approve_res = await client.post(
            "/hitl/approve",
            json={
                "tool_name": "delete_customer_record",
                "arguments": {"customer_id": 1, "tenant_id": "acme"},
                "tenant_id": "acme",
                "approver": "alice-secops",
                "ttl_seconds": 120,
            },
        )
        assert approve_res.status_code == 200
        token = approve_res.json()["token"]
        assert token.startswith("hitl1.")

        # Authorized first call succeeds.
        ok_res = await client.post(
            "/mcp/call",
            json={
                "tool_name": "delete_customer_record",
                "arguments": {
                    "customer_id": 1,
                    "tenant_id": "acme",
                    "approval_token": token,
                },
                "expected_tenant_id": "acme",
            },
        )
        assert ok_res.status_code == 200
        assert ok_res.json()["result"]["deleted"] is True

        # Replay of the consumed token returns 403.
        replay_res = await client.post(
            "/mcp/call",
            json={
                "tool_name": "delete_customer_record",
                "arguments": {
                    "customer_id": 1,
                    "tenant_id": "acme",
                    "approval_token": token,
                },
                "expected_tenant_id": "acme",
            },
        )
        assert replay_res.status_code == 403
        assert "already consumed" in replay_res.json()["detail"]


def test_cli_approve_command_issues_verifiable_token_and_masks_secret(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("HITL_SIGNING_SECRET", _TEST_HITL_SECRET)
    get_settings.cache_clear()
    try:
        rc = cli_main(
            [
                "approve",
                "delete_customer_record",
                "--args",
                '{"customer_id": 1, "tenant_id": "acme"}',
                "--tenant-id",
                "acme",
                "--approver",
                "cli-reviewer",
                "--json",
            ]
        )
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["token"].startswith("hitl1.")
        assert _TEST_HITL_SECRET not in json.dumps(payload)

        # Verify the CLI-issued token against a manager sharing the configured signing secret.
        manager = HITLApprovalManager(signing_secret=_TEST_HITL_SECRET)
        verified = manager.verify_and_consume(
            payload["token"],
            tool_name="delete_customer_record",
            arguments={"customer_id": 1, "tenant_id": "acme"},
            tenant_id="acme",
        )
        assert verified.approver == "cli-reviewer"

        # Invalid JSON args return exit code 1 cleanly.
        bad_rc = cli_main(["approve", "delete_customer_record", "--args", "not-json"])
        assert bad_rc == 1
        assert "Invalid --args JSON" in capsys.readouterr().out
    finally:
        get_settings.cache_clear()
