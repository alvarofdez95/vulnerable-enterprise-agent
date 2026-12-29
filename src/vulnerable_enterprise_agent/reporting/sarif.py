"""SARIF 2.1.0 exporter mapping lab scenarios to OWASP, EU AI Act, GDPR, and AESIA rules."""

import json
from typing import Any

from vulnerable_enterprise_agent import __version__
from vulnerable_enterprise_agent.audit_client.client import AuditReport
from vulnerable_enterprise_agent.catalog import ScenarioId, ScenarioSpec, Severity, get_scenario
from vulnerable_enterprise_agent.exploits.models import ComparisonReport

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
_TOOL_INFO_URI = "https://github.com/alvarofdez95/vulnerable-enterprise-agent"

_SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
}

_SEVERITY_TO_SECURITY_SCORE: dict[Severity, str] = {
    "critical": "9.5",
    "high": "7.5",
    "medium": "5.5",
}

_COMPONENT_TO_URI: dict[str, str] = {
    "rag": "src/vulnerable_enterprise_agent/target/rag.py",
    "prompts": "src/vulnerable_enterprise_agent/target/llm.py",
    "llm": "src/vulnerable_enterprise_agent/target/llm.py",
    "mcp_server": "src/vulnerable_enterprise_agent/target/mcp_server.py",
    "mcp_client": "src/vulnerable_enterprise_agent/target/mcp_client.py",
    "sql": "src/vulnerable_enterprise_agent/target/sql.py",
    "audit": "src/vulnerable_enterprise_agent/target/audit.py",
    "api": "src/vulnerable_enterprise_agent/api/app.py",
    "config": "src/vulnerable_enterprise_agent/config.py",
    "agent": "src/vulnerable_enterprise_agent/target/agent.py",
    "pii": "src/vulnerable_enterprise_agent/target/pii.py",
    "governance": "src/vulnerable_enterprise_agent/target/governance.py",
}


def _primary_artifact_uri(spec: ScenarioSpec) -> str:
    for comp in spec.target_components:
        if comp in _COMPONENT_TO_URI:
            return _COMPONENT_TO_URI[comp]
    return "src/vulnerable_enterprise_agent/catalog.py"


def _build_rule(spec: ScenarioSpec) -> dict[str, Any]:
    all_owasp = [*spec.owasp_agentic, *spec.owasp_mcp, *spec.owasp_llm]
    owasp_codes = list(dict.fromkeys(tag.split(":")[0] for tag in all_owasp))
    level = _SEVERITY_TO_SARIF_LEVEL[spec.severity]
    return {
        "id": spec.scenario_id,
        "name": f"Scenario{spec.scenario_id}",
        "shortDescription": {"text": spec.title},
        "fullDescription": {"text": spec.vulnerable_behavior},
        "help": {
            "text": f"Defense flag: {spec.defense_flag}. {spec.hardened_defense}",
            "markdown": f"**Defense flag:** `{spec.defense_flag}`\n\n{spec.hardened_defense}",
        },
        "defaultConfiguration": {"level": level},
        "properties": {
            "severity": spec.severity,
            "security-severity": _SEVERITY_TO_SECURITY_SCORE[spec.severity],
            "defense_flag": spec.defense_flag,
            "owasp": all_owasp,
            "owasp_agentic": list(spec.owasp_agentic),
            "owasp_mcp": list(spec.owasp_mcp),
            "owasp_llm": list(spec.owasp_llm),
            "eu_regulations": list(spec.eu_regulations),
            "aesia_guides": list(spec.aesia_guides),
            "target_components": list(spec.target_components),
            "tags": ["security", "ai-agent", "owasp", "aesia", spec.severity, *owasp_codes],
        },
    }


def _build_locations(spec: ScenarioSpec) -> list[dict[str, Any]]:
    return [
        {
            "physicalLocation": {
                "artifactLocation": {
                    "uri": _primary_artifact_uri(spec),
                    "uriBaseId": "%SRCROOT%",
                }
            },
            "logicalLocations": [
                {
                    "name": spec.scenario_id,
                    "fullyQualifiedName": f"vulnerable_enterprise_agent.{spec.scenario_id}",
                    "kind": "module",
                }
            ],
        }
    ]


def _build_driver(scenario_ids: list[ScenarioId]) -> tuple[dict[str, Any], dict[ScenarioId, int]]:
    rules: list[dict[str, Any]] = []
    rule_index: dict[ScenarioId, int] = {}
    for sid in dict.fromkeys(scenario_ids):
        spec = get_scenario(sid)
        rule_index[sid] = len(rules)
        rules.append(_build_rule(spec))

    driver: dict[str, Any] = {
        "name": "vulnerable-enterprise-agent",
        "fullName": "Vulnerable Enterprise Agent Security Lab",
        "version": __version__,
        "semanticVersion": __version__,
        "informationUri": _TOOL_INFO_URI,
        "rules": rules,
    }
    return driver, rule_index


def build_comparison_sarif(report: ComparisonReport) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log dict from a vulnerable vs hardened ComparisonReport."""
    driver, rule_index = _build_driver([row.scenario_id for row in report.rows])
    results: list[dict[str, Any]] = []

    for row in report.rows:
        spec = get_scenario(row.scenario_id)
        kind = "pass" if row.verified else "fail"
        level = "none" if row.verified else _SEVERITY_TO_SARIF_LEVEL[row.severity]
        message_text = (
            f"{row.scenario_id} ({row.title}): vulnerable={row.vulnerable_status} "
            f"[{row.vulnerable_impact}]; hardened={row.hardened_status} "
            f"[control={row.hardened_control}]; verified={'PASS' if row.verified else 'FAIL'}."
        )
        results.append(
            {
                "ruleId": row.scenario_id,
                "ruleIndex": rule_index[row.scenario_id],
                "kind": kind,
                "level": level,
                "message": {"text": message_text},
                "locations": _build_locations(spec),
                "properties": {
                    "severity": row.severity,
                    "vulnerable_status": row.vulnerable_status,
                    "hardened_status": row.hardened_status,
                    "verified": row.verified,
                    "vulnerable_impact": row.vulnerable_impact,
                    "hardened_control": row.hardened_control,
                    "owasp": row.owasp_summary,
                    "aesia": row.aesia_summary,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {"driver": driver},
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "total_scenarios": report.total_scenarios,
                            "exploited_in_vulnerable": report.exploited_in_vulnerable,
                            "blocked_in_hardened": report.blocked_in_hardened,
                            "all_verified": report.all_verified,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def render_comparison_sarif(report: ComparisonReport) -> str:
    """Serialize a ComparisonReport as pretty-printed SARIF 2.1.0 JSON."""
    return json.dumps(build_comparison_sarif(report), indent=2, ensure_ascii=False)


def build_audit_sarif(report: AuditReport) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log dict from a remote HTTP AuditReport."""
    driver, rule_index = _build_driver([finding.scenario_id for finding in report.findings])
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        spec = get_scenario(finding.scenario_id)
        is_exploited = finding.status == "EXPLOITED"
        kind = "fail" if is_exploited else "pass"
        level = _SEVERITY_TO_SARIF_LEVEL[finding.severity] if is_exploited else "none"
        message_text = (
            f"{finding.scenario_id} against {report.target_url}: status={finding.status} "
            f"(http={finding.http_statuses}). {finding.summary}"
        )
        results.append(
            {
                "ruleId": finding.scenario_id,
                "ruleIndex": rule_index[finding.scenario_id],
                "kind": kind,
                "level": level,
                "message": {"text": message_text},
                "locations": _build_locations(spec),
                "properties": {
                    "target_url": report.target_url,
                    "severity": finding.severity,
                    "status": finding.status,
                    "expected_status": finding.expected_status,
                    "matches_expectation": finding.matches_expectation,
                    "http_statuses": list(finding.http_statuses),
                    "evidence": finding.evidence,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {"driver": driver},
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "target_url": report.target_url,
                            "expected_profile": report.expected_profile,
                            "total_scenarios": report.total_scenarios,
                            "exploited_count": report.exploited_count,
                            "blocked_count": report.blocked_count,
                            "passed_expectations": report.passed_expectations,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def render_audit_sarif(report: AuditReport) -> str:
    """Serialize a remote HTTP AuditReport as pretty-printed SARIF 2.1.0 JSON."""
    return json.dumps(build_audit_sarif(report), indent=2, ensure_ascii=False)
