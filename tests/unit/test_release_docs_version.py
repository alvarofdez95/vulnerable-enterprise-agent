"""Unit tests verifying D1 version consistency (0.2.0) and core release documentation."""

import tomllib
from pathlib import Path

from vulnerable_enterprise_agent import __version__

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_version_is_consistent_across_package_docker_and_changelog() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    pkg_version = pyproject["project"]["version"]
    assert pkg_version == "0.2.0"
    assert __version__ == pkg_version

    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert f"ARG APP_VERSION={pkg_version}" in dockerfile

    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert f"${{APP_VERSION:-{pkg_version}}}" in compose

    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{pkg_version}]" in changelog
    assert "## [0.1.0]" in changelog


def test_d1_documentation_files_cover_threat_model_scenarios_and_security() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Qué demuestra este laboratorio" in readme
    assert "vuln-agent audit" in readme
    assert "ASI10" in readme
    assert "MCP10" in readme
    assert "docs/THREAT_MODEL.md" in readme
    assert "docs/ADDING_A_SCENARIO.md" in readme

    threat_model = (REPO_ROOT / "docs" / "THREAT_MODEL.md").read_text(encoding="utf-8")
    assert "LAB_ADMIN_TOKEN" in threat_model
    assert "BrowserProtectionMiddleware" in threat_model
    assert "RequestLimitsMiddleware" in threat_model

    adding_guide = (REPO_ROOT / "docs" / "ADDING_A_SCENARIO.md").read_text(encoding="utf-8")
    assert "DefenseFlags" in adding_guide
    assert "SCENARIO_CATALOG" in adding_guide
    assert "vuln-agent matrix --flags all --verify" in adding_guide

    security = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "LAB_ADMIN_TOKEN" in security
    assert "LAB_TENANT_TOKENS" in security
    assert "BrowserProtectionMiddleware" in security
    assert "S01`-`S15" in security
