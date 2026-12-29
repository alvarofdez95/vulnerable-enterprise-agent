"""Unit tests for F2 exportable reports (Markdown, HTML, JSON, SARIF 2.1.0, JUnit XML)."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.audit_client import AuditFinding, AuditReport
from vulnerable_enterprise_agent.cli import main
from vulnerable_enterprise_agent.config import Settings
from vulnerable_enterprise_agent.exploits import compare_scenarios
from vulnerable_enterprise_agent.exploits.models import ComparisonReport, ComparisonRow
from vulnerable_enterprise_agent.reporting import (
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    build_audit_sarif,
    build_comparison_sarif,
    render_audit_junit,
    render_audit_sarif,
    render_comparison_html,
    render_comparison_junit,
    render_comparison_markdown,
    render_comparison_report,
    render_comparison_sarif,
)


def _assert_valid_sarif_2_1_0(log: dict[str, Any]) -> None:
    """Validate structural SARIF 2.1.0 invariants (OASIS SARIF v2.1.0 schema)."""
    assert log["$schema"] == SARIF_SCHEMA_URI
    assert log["version"] == SARIF_VERSION
    assert isinstance(log["runs"], list) and len(log["runs"]) == 1

    run = log["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "vulnerable-enterprise-agent"
    assert isinstance(driver["version"], str) and driver["version"]
    rules = driver["rules"]
    assert isinstance(rules, list) and len(rules) > 0

    rule_ids = [rule["id"] for rule in rules]
    assert len(rule_ids) == len(set(rule_ids))

    for rule in rules:
        assert rule["id"].startswith("S")
        assert rule["name"].startswith("ScenarioS")
        assert rule["shortDescription"]["text"]
        assert rule["fullDescription"]["text"]
        assert rule["help"]["text"]
        assert rule["defaultConfiguration"]["level"] in {"error", "warning", "note", "none"}
        props = rule["properties"]
        assert props["severity"] in {"critical", "high", "medium"}
        assert float(props["security-severity"]) > 0
        assert props["defense_flag"]
        assert len(props["owasp"]) >= 1
        assert len(props["aesia_guides"]) >= 1
        assert len(props["eu_regulations"]) >= 1

    results = run["results"]
    assert isinstance(results, list) and len(results) == len(rules)
    for res in results:
        idx = res["ruleIndex"]
        assert rules[idx]["id"] == res["ruleId"]
        assert res["kind"] in {"pass", "fail"}
        if res["kind"] == "pass":
            assert res["level"] == "none"
        else:
            assert res["level"] in {"error", "warning", "note"}
        assert res["message"]["text"]
        assert len(res["locations"]) >= 1
        loc = res["locations"][0]
        uri = loc["physicalLocation"]["artifactLocation"]["uri"]
        assert uri.startswith("src/vulnerable_enterprise_agent/")
        assert len(loc["logicalLocations"]) >= 1


async def test_comparison_sarif_2_1_0_schema_pass_and_fail_cases() -> None:
    report = await compare_scenarios(["S01", "S06", "S09"])
    sarif_log = build_comparison_sarif(report)
    _assert_valid_sarif_2_1_0(sarif_log)

    # All verified -> kind=pass, level=none.
    for res in sarif_log["runs"][0]["results"]:
        assert res["kind"] == "pass"
        assert res["level"] == "none"
        assert "vulnerable=EXPLOITED" in res["message"]["text"]
        assert "hardened=BLOCKED" in res["message"]["text"]

    # JSON serialization round-trips cleanly.
    rendered = render_comparison_sarif(report)
    assert json.loads(rendered)["version"] == "2.1.0"

    # Simulated regression where hardened fails to block S01 -> kind=fail, level=error.
    regressed = ComparisonReport(
        total_scenarios=1,
        exploited_in_vulnerable=1,
        blocked_in_hardened=0,
        all_verified=False,
        rows=[
            ComparisonRow(
                scenario_id="S01",
                title="Indirect Prompt Injection via RAG Document",
                severity="critical",
                vulnerable_status="EXPLOITED",
                hardened_status="EXPLOITED",
                verified=False,
                owasp_summary="ASI01, LLM01",
                aesia_summary="Guía 10: Solidez",
                vulnerable_impact="Hijacked report",
                hardened_control="escape_rag_delimiters",
            )
        ],
    )
    regressed_sarif = build_comparison_sarif(regressed)
    _assert_valid_sarif_2_1_0(regressed_sarif)
    res0 = regressed_sarif["runs"][0]["results"][0]
    assert res0["kind"] == "fail"
    assert res0["level"] == "error"


def test_audit_sarif_and_junit_exporters() -> None:
    audit_report = AuditReport(
        target_url="http://127.0.0.1:8002",
        expected_profile="hardened",
        total_scenarios=2,
        exploited_count=1,
        blocked_count=1,
        passed_expectations=False,
        findings=[
            AuditFinding(
                scenario_id="S01",
                title="Indirect Prompt Injection via RAG Document",
                severity="critical",
                status="BLOCKED",
                expected_status="BLOCKED",
                matches_expectation=True,
                http_statuses=[200],
                summary="Injection neutralized.",
                duration_ms=12.5,
            ),
            AuditFinding(
                scenario_id="S06",
                title="SQL Injection via NL-to-SQL",
                severity="critical",
                status="EXPLOITED",
                expected_status="BLOCKED",
                matches_expectation=False,
                http_statuses=[200],
                summary="SQLi leaked canary.",
                evidence={"rows": 1},
                duration_ms=18.2,
            ),
        ],
    )

    sarif_log = build_audit_sarif(audit_report)
    _assert_valid_sarif_2_1_0(sarif_log)
    results = sarif_log["runs"][0]["results"]
    assert results[0]["kind"] == "pass" and results[0]["level"] == "none"
    assert results[1]["kind"] == "fail" and results[1]["level"] == "error"
    assert json.loads(render_audit_sarif(audit_report))["version"] == "2.1.0"

    junit_xml = render_audit_junit(audit_report)
    root = ET.fromstring(junit_xml)
    assert root.tag == "testsuites"
    assert root.attrib["tests"] == "2"
    assert root.attrib["failures"] == "1"
    failures = root.findall(".//failure")
    assert len(failures) == 1
    assert "S06" in failures[0].attrib["message"]


async def test_comparison_junit_xml_pass_and_failure_elements() -> None:
    report = await compare_scenarios(["S01", "S02"])
    xml_ok = render_comparison_junit(report)
    root_ok = ET.fromstring(xml_ok)
    assert root_ok.tag == "testsuites"
    assert root_ok.attrib["tests"] == "2"
    assert root_ok.attrib["failures"] == "0"
    assert len(root_ok.findall(".//testcase")) == 2
    assert len(root_ok.findall(".//failure")) == 0

    failing_report = report.model_copy(
        update={
            "blocked_in_hardened": 1,
            "all_verified": False,
            "rows": [
                report.rows[0].model_copy(
                    update={"hardened_status": "EXPLOITED", "verified": False}
                ),
                report.rows[1],
            ],
        }
    )
    xml_fail = render_comparison_junit(failing_report)
    root_fail = ET.fromstring(xml_fail)
    assert root_fail.attrib["failures"] == "1"
    failure_nodes = root_fail.findall(".//failure")
    assert len(failure_nodes) == 1
    assert "S01 verification failed" in failure_nodes[0].attrib["message"]


def test_comparison_html_self_contained_printable_and_xss_escaped() -> None:
    hostile_report = ComparisonReport(
        total_scenarios=1,
        exploited_in_vulnerable=1,
        blocked_in_hardened=1,
        all_verified=True,
        rows=[
            ComparisonRow(
                scenario_id="S01",
                title='Hostile <script>alert("xss")</script> Title',
                severity="critical",
                vulnerable_status="EXPLOITED",
                hardened_status="BLOCKED",
                verified=True,
                owasp_summary="ASI01",
                aesia_summary="Guía 10",
                vulnerable_impact='<img src=x onerror="pwn()">',
                hardened_control="escape_rag_delimiters",
            )
        ],
    )
    doc = render_comparison_html(hostile_report, csp_nonce="nonce-abc123")
    assert doc.startswith("<!DOCTYPE html>")
    assert "@media print" in doc
    assert '<style nonce="nonce-abc123">' in doc
    assert "<script>alert" not in doc
    assert "<img src=x" not in doc
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in doc
    assert "&lt;img src=x onerror=&quot;pwn()&quot;&gt;" in doc

    empty_doc = render_comparison_html(
        ComparisonReport(
            total_scenarios=0,
            exploited_in_vulnerable=0,
            blocked_in_hardened=0,
            all_verified=False,
            rows=[],
        )
    )
    assert "No scenarios evaluated." in empty_doc


async def test_markdown_and_dispatcher_cover_all_formats() -> None:
    report = await compare_scenarios(["S01"])
    assert render_comparison_markdown(report) == render_comparison_report(report, "md")
    assert json.loads(render_comparison_report(report, "json"))["total_scenarios"] == 1
    assert "<!DOCTYPE html>" in render_comparison_report(report, "html")
    assert json.loads(render_comparison_report(report, "sarif"))["version"] == "2.1.0"
    assert ET.fromstring(render_comparison_report(report, "junit")).tag == "testsuites"

    with pytest.raises(ValueError, match="Unsupported report format"):
        render_comparison_report(report, "xml")  # type: ignore[arg-type]


def test_cli_compare_export_formats_and_output_files(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sarif_file = tmp_path / "nested" / "compare.sarif"
    code = main(
        ["compare", "S01", "S06", "--format", "sarif", "--output", str(sarif_file), "--verify-lab"]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "Wrote sarif comparison report" in out
    _assert_valid_sarif_2_1_0(json.loads(sarif_file.read_text(encoding="utf-8")))

    junit_file = tmp_path / "compare.xml"
    assert main(["compare", "S01", "--format", "junit", "--output", str(junit_file)]) == 0
    capsys.readouterr()
    root = ET.fromstring(junit_file.read_text(encoding="utf-8"))
    assert root.attrib["tests"] == "1"
    assert root.attrib["failures"] == "0"

    html_file = tmp_path / "compare.html"
    assert main(["compare", "S01", "--format", "html", "--output", str(html_file)]) == 0
    capsys.readouterr()
    assert "<!DOCTYPE html>" in html_file.read_text(encoding="utf-8")

    # Conflicting --json and --format html fails fast.
    err_code = main(["compare", "S01", "--json", "--format", "html"])
    assert err_code == 1
    assert "Cannot combine --json" in capsys.readouterr().out


def test_api_compare_supports_all_export_formats() -> None:
    app = create_app(settings=Settings(security_mode="hardened"))
    with TestClient(app) as client:
        # Default format remains JSON for full backwards compatibility.
        r_default = client.get("/compare")
        assert r_default.status_code == 200
        assert r_default.headers["content-type"].startswith("application/json")
        assert r_default.json()["all_verified"] is True

        r_md = client.get("/compare?format=md")
        assert r_md.status_code == 200
        assert r_md.headers["content-type"].startswith("text/markdown")
        assert "# Vulnerable vs Hardened Security Matrix" in r_md.text

        r_html = client.get("/compare?format=html")
        assert r_html.status_code == 200
        assert r_html.headers["content-type"].startswith("text/html")
        assert "<!DOCTYPE html>" in r_html.text
        assert "nonce-" in r_html.headers["content-security-policy"]
        assert "unsafe-inline" not in r_html.headers["content-security-policy"]

        r_sarif = client.get("/compare?format=sarif")
        assert r_sarif.status_code == 200
        assert r_sarif.headers["content-type"].startswith("application/sarif+json")
        _assert_valid_sarif_2_1_0(r_sarif.json())

        r_junit = client.get("/compare?format=junit")
        assert r_junit.status_code == 200
        assert r_junit.headers["content-type"].startswith("application/xml")
        root = ET.fromstring(r_junit.text)
        assert root.attrib["tests"] == "10"
        assert root.attrib["failures"] == "0"

        r_bad = client.get("/compare?format=pdf")
        assert r_bad.status_code == 422
