"""Unit tests guarding C1 strict CI pipeline and coverage configuration invariants."""

import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_ci_workflow_enforces_strict_gates_matrix_reports_and_docker_audit() -> None:
    workflow = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    # Python 3.12 and 3.13 matrix.
    assert '"3.12"' in workflow
    assert '"3.13"' in workflow

    # Lockfile, coverage threshold, dependency audit, and mutation suite.
    assert "uv lock --check" in workflow
    assert "--cov-fail-under=95" in workflow
    assert "uv audit --locked" in workflow
    assert "pytest -m mutation" in workflow

    # Exportable SARIF and JUnit reports published as CI artifacts.
    assert "--format sarif" in workflow
    assert "--format junit" in workflow
    assert "actions/upload-artifact@v4" in workflow

    # Docker image build, safe defaults verification, and live external HTTP audit on both ports.
    assert "docker compose build" in workflow
    assert "docker compose up -d" in workflow
    assert "docker compose down -v --remove-orphans" in workflow
    assert "vuln-agent audit" in workflow
    assert "http://127.0.0.1:8001" in workflow
    assert "--expect vulnerable" in workflow
    assert "http://127.0.0.1:8002" in workflow
    assert "--expect hardened" in workflow
    assert "--fail-on-exploited" in workflow


def test_pyproject_enforces_coverage_floor() -> None:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    cov_report = data["tool"]["coverage"]["report"]
    assert cov_report["fail_under"] >= 95
