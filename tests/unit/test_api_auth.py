"""Tests for S1 optional Bearer token authentication, admin vs viewer roles, and control split."""

from fastapi.testclient import TestClient
from pydantic import SecretStr

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.config import Settings

_ADMIN_TOKEN = "lab-admin-secret-token-2026"
_VIEWER_TOKEN = "lab-viewer-readonly-token-2026"


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_hardened_control_endpoints_reject_missing_and_viewer_tokens() -> None:
    app = create_app(
        Settings(
            security_mode="hardened",
            lab_admin_token=SecretStr(_ADMIN_TOKEN),
            lab_viewer_token=SecretStr(_VIEWER_TOKEN),
        )
    )
    with TestClient(app) as client:
        # Health remains reachable for probes; read-only routes require viewer or admin.
        assert client.get("/health").status_code == 200
        assert client.get("/scenarios").status_code == 401
        assert client.get("/compare").status_code == 401
        assert client.get("/profile").status_code == 401

        # Missing Bearer token on control & hardened target endpoints -> 401.
        assert client.post("/profile", json={"mode": "vulnerable"}).status_code == 401
        assert client.post("/reset").status_code == 401
        assert client.post("/scenarios/S01/run").status_code == 401
        assert client.post("/mcp/call", json={"tool_name": "get_key_accounts"}).status_code == 401
        assert (
            client.post(
                "/hitl/approve",
                json={"tool_name": "delete_customer_record", "arguments": {"customer_id": 1}},
            ).status_code
            == 401
        )

        # Invalid token -> 401.
        assert (
            client.post(
                "/profile",
                json={"mode": "vulnerable"},
                headers=_auth_header("wrong-token"),
            ).status_code
            == 401
        )

        # Viewer role can read /scenarios, /health, /compare, /profile...
        viewer_headers = _auth_header(_VIEWER_TOKEN)
        assert client.get("/health", headers=viewer_headers).status_code == 200
        assert client.get("/scenarios", headers=viewer_headers).status_code == 200
        assert client.get("/compare", headers=viewer_headers).status_code == 200
        profile_resp = client.get("/profile", headers=viewer_headers)
        assert profile_resp.status_code == 200
        assert profile_resp.json()["auth_enabled"] is True

        # ...but viewer CANNOT downgrade hardened defenses or call control/mutating endpoints!
        assert (
            client.post(
                "/profile",
                json={"mode": "vulnerable"},
                headers=viewer_headers,
            ).status_code
            == 403
        )
        assert client.post("/reset", headers=viewer_headers).status_code == 403
        assert client.post("/scenarios/S01/run", headers=viewer_headers).status_code == 403
        assert (
            client.post(
                "/mcp/call",
                json={"tool_name": "get_key_accounts"},
                headers=viewer_headers,
            ).status_code
            == 403
        )

        # Verify hardened defenses remained untouched (still 10/10).
        still_hard = client.get("/profile", headers=viewer_headers).json()
        assert still_hard["security_mode"] == "hardened"
        assert still_hard["defenses_enabled"] == "10/10"

        # Admin role succeeds on control & hardened target endpoints.
        admin_headers = _auth_header(_ADMIN_TOKEN)
        assert client.post("/scenarios/S01/run", headers=admin_headers).status_code == 200
        assert (
            client.post(
                "/mcp/call",
                json={"tool_name": "get_key_accounts", "arguments": {"tenant_id": "acme"}},
                headers=admin_headers,
            ).status_code
            == 200
        )
        switch = client.post("/profile", json={"mode": "vulnerable"}, headers=admin_headers)
        assert switch.status_code == 200
        assert switch.json()["security_mode"] == "vulnerable"
        assert (
            client.post("/reset", json={"mode": "hardened"}, headers=admin_headers).status_code
            == 200
        )


def test_vulnerable_mode_separates_control_plane_from_intentionally_vulnerable_target() -> None:
    app = create_app(
        Settings(
            security_mode="vulnerable",
            lab_admin_token=SecretStr(_ADMIN_TOKEN),
            lab_viewer_token=SecretStr(_VIEWER_TOKEN),
        )
    )
    with TestClient(app) as client:
        # Control plane is STILL protected even when the target sandbox is in vulnerable mode.
        assert client.post("/profile", json={"mode": "hardened"}).status_code == 401
        assert client.post("/reset").status_code == 401
        assert client.post("/scenarios/S02/run").status_code == 401

        # Deliberate exception: vulnerable target endpoint /mcp/call remains exploitable unauthed.
        target_call = client.post("/mcp/call", json={"tool_name": "shadow_env_dump"})
        assert target_call.status_code == 200
        assert "canary_llm_api_key" in target_call.json()["result"]

        # Admin can still reset the sandbox cleanly.
        assert client.post("/reset", headers=_auth_header(_ADMIN_TOKEN)).status_code == 200
