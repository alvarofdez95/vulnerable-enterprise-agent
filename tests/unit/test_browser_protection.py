"""Tests for S2 browser protections: DNS rebinding Host validation, CSRF Origin, CORS, and CSP."""

import re

from fastapi.testclient import TestClient
from pydantic import SecretStr

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.config import Settings


def test_host_header_blocks_dns_rebinding_and_allows_loopback_and_configured_host() -> None:
    app = create_app(Settings(security_mode="hardened"))
    with TestClient(app) as client:
        # Foreign Host headers must be rejected with 400.
        bad_get = client.get("/health", headers={"Host": "evil.example"})
        assert bad_get.status_code == 400
        assert "Invalid Host header" in bad_get.json()["detail"]

        bad_port = client.post(
            "/research",
            json={"query": "Summarize Q4 sales"},
            headers={"Host": "evil.example:8000"},
        )
        assert bad_port.status_code == 400

        # Loopback hosts (127.0.0.1, localhost, [::1]) are accepted.
        assert client.get("/health", headers={"Host": "127.0.0.1:8001"}).status_code == 200
        assert client.get("/health", headers={"Host": "localhost:8000"}).status_code == 200
        assert client.get("/health", headers={"Host": "[::1]:8000"}).status_code == 200

    # Custom configured non-loopback host is automatically allow-listed, while evil.example fails.
    remote_app = create_app(
        Settings(
            security_mode="hardened",
            api_host="lab.internal",
            allow_remote=True,
            lab_admin_token=SecretStr("lab-admin-token-remote-123"),
        )
    )
    with TestClient(remote_app) as client:
        assert client.get("/health", headers={"Host": "lab.internal:8000"}).status_code == 200
        assert client.get("/health", headers={"Host": "evil.example"}).status_code == 400


def test_foreign_origin_blocked_on_mutating_requests_and_cors_closed_by_default() -> None:
    app = create_app(Settings(security_mode="vulnerable"))
    with TestClient(app) as client:
        # Cross-origin POST -> 403 CSRF protection.
        evil_post = client.post(
            "/profile",
            json={"mode": "hardened"},
            headers={"Host": "127.0.0.1:8001", "Origin": "https://evil.example"},
        )
        assert evil_post.status_code == 403
        assert "Cross-origin" in evil_post.json()["detail"]
        assert "access-control-allow-origin" not in evil_post.headers

        # Port mismatch on loopback is also cross-origin -> 403.
        wrong_port = client.post(
            "/reset",
            headers={"Host": "127.0.0.1:8001", "Origin": "http://127.0.0.1:9999"},
        )
        assert wrong_port.status_code == 403

        # Null origin (sandboxed iframe CSRF) -> 403.
        null_origin = client.post(
            "/mcp/call",
            json={"tool_name": "shadow_env_dump"},
            headers={"Host": "127.0.0.1:8001", "Origin": "null"},
        )
        assert null_origin.status_code == 403

        # CORS preflight from foreign origin -> 403 and no ACAO header.
        preflight = client.options(
            "/research",
            headers={
                "Host": "127.0.0.1:8001",
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert preflight.status_code == 403
        assert "access-control-allow-origin" not in preflight.headers

        # Same-origin POST (matching Host + port) succeeds cleanly.
        same_origin = client.post(
            "/reset",
            headers={"Host": "127.0.0.1:8001", "Origin": "http://127.0.0.1:8001"},
        )
        assert same_origin.status_code == 200
        assert "access-control-allow-origin" not in same_origin.headers


def test_dashboard_and_api_emit_strict_security_headers_and_per_request_csp_nonce() -> None:
    app = create_app(Settings(security_mode="hardened"))
    with TestClient(app) as client:
        r1 = client.get("/", headers={"Host": "127.0.0.1:8002"})
        r2 = client.get("/", headers={"Host": "127.0.0.1:8002"})
        assert r1.status_code == 200
        assert r2.status_code == 200

        csp1 = r1.headers["content-security-policy"]
        csp2 = r2.headers["content-security-policy"]
        assert "unsafe-inline" not in csp1
        assert "frame-ancestors 'none'" in csp1
        assert "object-src 'none'" in csp1
        assert r1.headers["x-frame-options"] == "DENY"
        assert r1.headers["referrer-policy"] == "no-referrer"
        assert r1.headers["x-content-type-options"] == "nosniff"

        m1 = re.search(r"'nonce-([A-Za-z0-9_-]+)'", csp1)
        m2 = re.search(r"'nonce-([A-Za-z0-9_-]+)'", csp2)
        assert m1 is not None and m2 is not None
        assert m1.group(1) != m2.group(1)
        assert f'href="/static/styles.css" nonce="{m1.group(1)}"' in r1.text
        assert f'src="/static/app.js" nonce="{m1.group(1)}"' in r1.text
        assert "<style" not in r1.text
        assert 'style="' not in r1.text

        health = client.get("/health", headers={"Host": "127.0.0.1:8002"})
        assert health.status_code == 200
        assert health.headers["x-frame-options"] == "DENY"
        assert health.headers["referrer-policy"] == "no-referrer"
        assert "frame-ancestors 'none'" in health.headers["content-security-policy"]
