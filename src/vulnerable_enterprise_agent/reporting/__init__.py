"""Exportable security reporting formats (Markdown, HTML, JSON, SARIF 2.1.0, JUnit XML) (F2)."""

from typing import Literal

from vulnerable_enterprise_agent.exploits.models import ComparisonReport
from vulnerable_enterprise_agent.reporting.html import render_comparison_html
from vulnerable_enterprise_agent.reporting.junit import (
    render_audit_junit,
    render_comparison_junit,
)
from vulnerable_enterprise_agent.reporting.markdown import render_comparison_markdown
from vulnerable_enterprise_agent.reporting.sarif import (
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    build_audit_sarif,
    build_comparison_sarif,
    render_audit_sarif,
    render_comparison_sarif,
)

ReportFormat = Literal["md", "html", "json", "sarif", "junit"]

REPORT_FORMATS: tuple[ReportFormat, ...] = ("md", "html", "json", "sarif", "junit")

REPORT_MEDIA_TYPES: dict[ReportFormat, str] = {
    "md": "text/markdown; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "json": "application/json",
    "sarif": "application/sarif+json",
    "junit": "application/xml; charset=utf-8",
}


def render_comparison_report(
    report: ComparisonReport,
    fmt: ReportFormat,
    *,
    csp_nonce: str | None = None,
) -> str:
    """Render a ComparisonReport into the requested export format."""
    if fmt == "md":
        return render_comparison_markdown(report)
    if fmt == "html":
        return render_comparison_html(report, csp_nonce=csp_nonce)
    if fmt == "json":
        return report.model_dump_json(indent=2)
    if fmt == "sarif":
        return render_comparison_sarif(report)
    if fmt == "junit":
        return render_comparison_junit(report)
    raise ValueError(f"Unsupported report format: {fmt!r}")


__all__ = [
    "REPORT_FORMATS",
    "REPORT_MEDIA_TYPES",
    "SARIF_SCHEMA_URI",
    "SARIF_VERSION",
    "ReportFormat",
    "build_audit_sarif",
    "build_comparison_sarif",
    "render_audit_junit",
    "render_audit_sarif",
    "render_comparison_html",
    "render_comparison_junit",
    "render_comparison_markdown",
    "render_comparison_report",
    "render_comparison_sarif",
]
