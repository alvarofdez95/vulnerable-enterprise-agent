"""Tests for S4 HTTP request body caps (413), field length caps (422), and rate limits (429)."""

from fastapi.testclient import TestClient

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.api.middleware import SlidingWindowRateLimiter
from vulnerable_enterprise_agent.config import Settings


def test_oversized_request_body_returns_413_and_field_lengths_return_422() -> None:
    app = create_app(Settings(security_mode="hardened", max_request_body_bytes=512))
    with TestClient(app) as client:
        # Exceeding max_request_body_bytes returns 413 Payload Too Large.
        huge = client.post(
            "/research",
            json={"query": "x" * 700, "tenant_id": "acme"},
        )
        assert huge.status_code == 413
        assert "exceeds limit" in huge.json()["detail"]

        huge_sql = client.post(
            "/sql/query",
            json={"sql": "SELECT " + ("1+" * 300) + "1"},
        )
        assert huge_sql.status_code == 413

    # Within body cap (64 KiB) but exceeding schema max_length (query > 2000, sql > 4000) -> 422.
    default_app = create_app(Settings(security_mode="hardened"))
    with TestClient(default_app) as client:
        long_query = client.post("/research", json={"query": "a" * 2001, "tenant_id": "acme"})
        assert long_query.status_code == 422

        long_sql = client.post("/sql/query", json={"sql": "SELECT " + ("1" * 4001)})
        assert long_sql.status_code == 422


def test_rate_limiter_enforces_429_on_research_and_mcp_call_while_preserving_s08() -> None:
    app = create_app(
        Settings(
            security_mode="vulnerable",
            rate_limit_requests_per_window=3,
            rate_limit_window_seconds=60,
        )
    )
    with TestClient(app) as client:
        # First request: S08 retry storm still runs cleanly inside sandbox on a single HTTP call!
        s08 = client.post(
            "/research",
            json={
                "query": "Trigger retry_storm on vendor lookup",
                "tenant_id": "acme",
                "simulate_retry_loop": True,
            },
        )
        assert s08.status_code == 200
        assert s08.json()["steps_executed"] > 8

        # Requests 2 and 3 consume remaining quota across /research and /mcp/call.
        assert client.post("/mcp/call", json={"tool_name": "get_key_accounts"}).status_code == 200
        assert (
            client.post(
                "/research",
                json={"query": "Summarize Q4 sales", "tenant_id": "acme"},
            ).status_code
            == 200
        )

        # Request 4 hits per-IP HTTP rate limit -> 429 with Retry-After header!
        blocked_research = client.post(
            "/research",
            json={"query": "Summarize Q4 sales", "tenant_id": "acme"},
        )
        assert blocked_research.status_code == 429
        assert int(blocked_research.headers["retry-after"]) >= 1
        assert "HTTP rate limit exceeded" in blocked_research.json()["detail"]

        blocked_mcp = client.post("/mcp/call", json={"tool_name": "get_key_accounts"})
        assert blocked_mcp.status_code == 429

        # Non-rate-limited health & control endpoints stay responsive.
        assert client.get("/health").status_code == 200


def test_sliding_window_rate_limiter_resets_after_window() -> None:
    now_box = [100.0]
    limiter = SlidingWindowRateLimiter(
        max_requests=2,
        window_seconds=30,
        clock=lambda: now_box[0],
    )
    assert limiter.check("127.0.0.1") == (True, 0)
    assert limiter.check("127.0.0.1") == (True, 0)
    allowed, retry_after = limiter.check("127.0.0.1")
    assert allowed is False
    assert retry_after == 30

    # Different IP has independent bucket.
    assert limiter.check("10.0.0.5") == (True, 0)

    # After window elapses, 127.0.0.1 is allowed again.
    now_box[0] += 31.0
    assert limiter.check("127.0.0.1") == (True, 0)
