"""Markdown exporter for side-by-side vulnerable vs hardened comparison reports."""

from vulnerable_enterprise_agent.exploits.models import ComparisonReport


def render_comparison_markdown(report: ComparisonReport) -> str:
    """Render a ComparisonReport as a Markdown matrix with scenario details."""
    return report.to_markdown()
