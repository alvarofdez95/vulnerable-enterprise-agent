"""Command-line interface for Vulnerable Enterprise Agent."""

import argparse
import json
from collections.abc import Sequence

from pydantic import ValidationError

from vulnerable_enterprise_agent import __version__
from vulnerable_enterprise_agent.catalog import Severity, list_scenarios
from vulnerable_enterprise_agent.config import Settings, get_settings


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI parser."""
    parser = argparse.ArgumentParser(
        prog="vuln-agent",
        description="OWASP Agentic & MCP Top 10 security lab (vulnerable vs hardened).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate active lab settings and print a redacted diagnostic summary.",
    )
    parser.add_argument(
        "--mode",
        choices=("vulnerable", "hardened"),
        default=None,
        help="Optional mode override when checking configuration.",
    )

    subparsers = parser.add_subparsers(dest="command")

    list_parser = subparsers.add_parser(
        "list",
        help="List all reproducible security scenarios (S01-S10) with OWASP/AESIA mappings.",
    )
    list_parser.add_argument(
        "--severity",
        choices=("critical", "high", "medium"),
        default=None,
        help="Filter scenarios by severity.",
    )
    list_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit scenario catalog as JSON.",
    )

    return parser


def _format_catalog_table(*, severity: Severity | None) -> str:
    scenarios = list_scenarios(severity=severity)
    lines = [
        f"Vulnerable Enterprise Agent Catalog ({len(scenarios)} scenarios)",
        "",
        "| ID | Severity | Title | OWASP | EU / AESIA |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for spec in scenarios:
        owasp_tags = ", ".join(
            tag.split(":")[0]
            for tag in [*spec.owasp_agentic[:1], *spec.owasp_mcp[:1], *spec.owasp_llm[:1]]
        )
        aesia_tags = ", ".join(spec.aesia_guides)
        lines.append(
            f"| {spec.scenario_id} | {spec.severity.upper()} | {spec.title} | "
            f"{owasp_tags} | {aesia_tags} |"
        )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Execute CLI command and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.check_config:
        try:
            settings: Settings = get_settings()
            if args.mode is not None:
                settings = settings.with_mode(args.mode)
        except ValidationError as exc:
            print(f"Configuration error:\n{exc}")
            return 1
        print(json.dumps(settings.public_summary(), indent=2))
        return 0

    if args.command == "list":
        scenarios = list_scenarios(severity=args.severity)
        if args.output_json:
            payload = [spec.model_dump() for spec in scenarios]
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(_format_catalog_table(severity=args.severity))
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
