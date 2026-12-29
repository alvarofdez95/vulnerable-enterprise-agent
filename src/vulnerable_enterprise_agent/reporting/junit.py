"""JUnit XML exporter for CI consumption and artifact publishing."""

import xml.etree.ElementTree as ET

from vulnerable_enterprise_agent.audit_client.client import AuditReport
from vulnerable_enterprise_agent.exploits.models import ComparisonReport


def _serialize_xml(root: ET.Element) -> str:
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n"


def render_comparison_junit(report: ComparisonReport) -> str:
    """Render a ComparisonReport as CI-compatible JUnit XML."""
    failures = sum(1 for row in report.rows if not row.verified)
    testsuites = ET.Element(
        "testsuites",
        attrib={
            "name": "vulnerable-enterprise-agent",
            "tests": str(len(report.rows)),
            "failures": str(failures),
            "errors": "0",
        },
    )
    suite = ET.SubElement(
        testsuites,
        "testsuite",
        attrib={
            "name": "vulnerable-vs-hardened-security-matrix",
            "tests": str(len(report.rows)),
            "failures": str(failures),
            "errors": "0",
            "skipped": "0",
        },
    )

    props = ET.SubElement(suite, "properties")
    ET.SubElement(
        props,
        "property",
        attrib={"name": "exploited_in_vulnerable", "value": str(report.exploited_in_vulnerable)},
    )
    ET.SubElement(
        props,
        "property",
        attrib={"name": "blocked_in_hardened", "value": str(report.blocked_in_hardened)},
    )
    ET.SubElement(
        props,
        "property",
        attrib={"name": "all_verified", "value": str(report.all_verified).lower()},
    )

    for row in report.rows:
        tc = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": "vulnerable_enterprise_agent.security_matrix",
                "name": f"{row.scenario_id}: {row.title}",
            },
        )
        if not row.verified:
            failure = ET.SubElement(
                tc,
                "failure",
                attrib={
                    "type": "SecurityVerificationFailure",
                    "message": (
                        f"{row.scenario_id} verification failed: "
                        f"vulnerable={row.vulnerable_status}, hardened={row.hardened_status}"
                    ),
                },
            )
            failure.text = (
                f"Expected vulnerable=EXPLOITED and hardened=BLOCKED.\n"
                f"Vulnerable impact: {row.vulnerable_impact}\n"
                f"Hardened control: {row.hardened_control}\n"
                f"OWASP: {row.owasp_summary}\n"
                f"AESIA: {row.aesia_summary}"
            )
        sys_out = ET.SubElement(tc, "system-out")
        sys_out.text = (
            f"severity={row.severity} owasp={row.owasp_summary} aesia={row.aesia_summary} "
            f"vulnerable={row.vulnerable_status} hardened={row.hardened_status} "
            f"control={row.hardened_control} impact={row.vulnerable_impact}"
        )

    return _serialize_xml(testsuites)


def render_audit_junit(report: AuditReport) -> str:
    """Render a remote HTTP AuditReport as CI-compatible JUnit XML."""
    failures = sum(1 for finding in report.findings if not finding.matches_expectation)
    total_time = sum(finding.duration_ms for finding in report.findings) / 1000.0

    testsuites = ET.Element(
        "testsuites",
        attrib={
            "name": "vulnerable-enterprise-agent-http-audit",
            "tests": str(len(report.findings)),
            "failures": str(failures),
            "errors": "0",
            "time": f"{total_time:.3f}",
        },
    )
    suite = ET.SubElement(
        testsuites,
        "testsuite",
        attrib={
            "name": f"http-audit:{report.target_url}",
            "tests": str(len(report.findings)),
            "failures": str(failures),
            "errors": "0",
            "skipped": "0",
            "time": f"{total_time:.3f}",
        },
    )

    for finding in report.findings:
        tc = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": "vulnerable_enterprise_agent.http_audit",
                "name": f"{finding.scenario_id}: {finding.title}",
                "time": f"{finding.duration_ms / 1000.0:.3f}",
            },
        )
        if not finding.matches_expectation:
            failure = ET.SubElement(
                tc,
                "failure",
                attrib={
                    "type": "AuditExpectationMismatch",
                    "message": (
                        f"{finding.scenario_id} returned {finding.status}, "
                        f"expected {finding.expected_status}"
                    ),
                },
            )
            failure.text = f"{finding.summary} (http={finding.http_statuses})"
        sys_out = ET.SubElement(tc, "system-out")
        sys_out.text = (
            f"target={report.target_url} status={finding.status} "
            f"http={finding.http_statuses} summary={finding.summary}"
        )

    return _serialize_xml(testsuites)
