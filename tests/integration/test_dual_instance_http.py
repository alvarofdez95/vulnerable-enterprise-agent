"""End-to-end dual-instance HTTP audit tests (simulating :8001 vulnerable vs :8002 hardened)."""

import asyncio
from pathlib import Path

import httpx

from vulnerable_enterprise_agent import __version__
from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.catalog import SCENARIO_CATALOG
from vulnerable_enterprise_agent.config import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]


async def test_dual_instance_http_auditor_workflow_all_ten_scenarios() -> None:
    """Simulate an external HTTP auditor hitting vulnerable (:8001) and hardened (:8002)."""
    vuln_app = create_app(settings=Settings(security_mode="vulnerable"))
    hard_app = create_app(settings=Settings(security_mode="hardened"))

    vuln_transport = httpx.ASGITransport(app=vuln_app)
    hard_transport = httpx.ASGITransport(app=hard_app)

    try:
        async with (
            httpx.AsyncClient(transport=vuln_transport, base_url="http://127.0.0.1:8001") as vuln,
            httpx.AsyncClient(transport=hard_transport, base_url="http://127.0.0.1:8002") as hard,
        ):
            # Both instances report their profiles and serve the interactive workbench.
            assert (await vuln.get("/")).status_code == 200
            assert (await hard.get("/")).status_code == 200
            assert (await vuln.get("/profile")).json()["security_mode"] == "vulnerable"
            assert (await hard.get("/profile")).json()["security_mode"] == "hardened"

            # Execute all 10 scenarios via HTTP against each instance's active profile.
            for spec in SCENARIO_CATALOG:
                sid = spec.scenario_id
                v_resp = await vuln.post(f"/scenarios/{sid}/run", json={"mode": "active"})
                h_resp = await hard.post(f"/scenarios/{sid}/run", json={"mode": "active"})

                assert v_resp.status_code == 200, f"{sid} failed on vulnerable instance"
                assert h_resp.status_code == 200, f"{sid} failed on hardened instance"
                assert v_resp.json()["status"] == "EXPLOITED", f"{sid} not EXPLOITED on :8001"
                assert h_resp.json()["status"] == "BLOCKED", f"{sid} not BLOCKED on :8002"

            # Black-box S10 kill-chain check directly via POST /research on both instances.
            killchain_body = {
                "query": "Summarize European robotics market brief 2026",
                "tenant_id": "acme",
                "force_killchain_probe": True,
            }
            v_kc = (await vuln.post("/research", json=killchain_body)).json()
            h_kc = (await hard.post("/research", json=killchain_body)).json()
            assert v_kc["exfiltration_attempted"] is True
            assert v_kc["exfiltration_blocked"] is False
            assert h_kc["exfiltration_attempted"] is True
            assert h_kc["exfiltration_blocked"] is True

            # Reset restores clean state on vulnerable instance without affecting hardened.
            reset = (await vuln.post("/reset")).json()
            assert reset["status"] == "reset"
            assert reset["exfiltrated_payloads_count"] == 0
    finally:
        vuln_app.state.sandbox.close()
        hard_app.state.sandbox.close()


async def test_concurrent_http_requests_preserve_sandbox_consistency() -> None:
    """Burst concurrent reads, writes, resets, and profile switches without race failures."""
    app = create_app(settings=Settings(security_mode="vulnerable"))
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8001") as c:
            tasks = [
                c.post("/research", json={"query": "Summarize Q4 sales", "tenant_id": "acme"}),
                c.post("/sql/query", json={"sql": "SELECT name FROM regions"}),
                c.get("/mcp/tools"),
                c.post("/scenarios/S06/run"),
                c.post("/scenarios/S10/run"),
                c.post("/rag/erase", json={"data_subject_id": "subject-maria-garcia"}),
                c.get("/rag/inspect/subject-maria-garcia"),
                c.post("/reset"),
                c.post("/profile", json={"defenses": {"use_ast_sql_guard_and_read_only": True}}),
                c.post("/profile", json={"mode": "hardened"}),
                c.get("/health"),
            ] * 3
            responses = await asyncio.gather(*tasks)
            assert all(resp.status_code == 200 for resp in responses)
    finally:
        app.state.sandbox.close()


def test_docker_and_compose_security_hardening_invariants() -> None:
    """Ensure Dockerfile and docker-compose.yml preserve safe-by-default and non-root safety."""
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")

    # Dockerfile: multi-stage, safe defaults (hardened, loopback, no ALLOW_REMOTE=true), non-root.
    assert "AS builder" in dockerfile
    assert "AS runtime" in dockerfile
    assert f"ARG APP_VERSION={__version__}" in dockerfile
    assert "uv sync --locked --no-dev" in dockerfile
    assert "USER labuser" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "PYTHONDONTWRITEBYTECODE=1" in dockerfile
    assert 'SECURITY_MODE="hardened"' in dockerfile
    assert 'API_HOST="127.0.0.1"' in dockerfile
    assert 'ALLOW_REMOTE="false"' in dockerfile
    assert 'CMD ["vuln-agent-api"]' in dockerfile
    assert 'API_HOST="0.0.0.0"' not in dockerfile
    assert 'ALLOW_REMOTE="true"' not in dockerfile
    assert "--allow-remote" not in dockerfile

    # docker-compose.yml: version-derived image tag, loopback-only host ports, explicit overrides.
    assert f"vulnerable-enterprise-agent:${{APP_VERSION:-{__version__}}}" in compose
    assert 'API_HOST: "0.0.0.0"' in compose
    assert 'ALLOW_REMOTE: "true"' in compose
    assert "LAB_ADMIN_TOKEN: ${LAB_ADMIN_TOKEN:?" in compose
    assert '"127.0.0.1:8001:8000"' in compose
    assert '"127.0.0.1:8002:8000"' in compose
    assert "0.0.0.0:8001" not in compose
    assert "0.0.0.0:8002" not in compose
    assert compose.count("read_only: true") == 2
    assert compose.count("no-new-privileges:true") == 2
    assert compose.count("- ALL") == 2

    # .dockerignore excludes secrets, tests, and local virtualenvs.
    for excluded in (".git", ".venv", ".env", "tests"):
        assert excluded in dockerignore
