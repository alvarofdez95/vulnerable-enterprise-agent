"""Command-line interface for Vulnerable Enterprise Agent."""

import argparse
import asyncio
import json
from collections.abc import Sequence
from typing import Literal, cast

from pydantic import ValidationError

from vulnerable_enterprise_agent import __version__
from vulnerable_enterprise_agent.catalog import (
    SCENARIO_CATALOG,
    ScenarioId,
    ScenarioSpec,
    Severity,
    get_scenario,
    list_scenarios,
)
from vulnerable_enterprise_agent.config import Settings, get_settings
from vulnerable_enterprise_agent.exploits import (
    compare_scenarios,
    implemented_scenario_ids,
    run_exploit,
)

_VALID_SCENARIO_IDS: tuple[str, ...] = tuple(spec.scenario_id for spec in SCENARIO_CATALOG)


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

    show_parser = subparsers.add_parser(
        "show",
        help="Inspect full OWASP/EU/AESIA details and defense flag for a single scenario.",
    )
    show_parser.add_argument(
        "scenario_id",
        type=str.upper,
        choices=_VALID_SCENARIO_IDS,
        help="Scenario identifier (S01 through S10, case-insensitive).",
    )
    show_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit scenario details as JSON.",
    )

    attack_parser = subparsers.add_parser(
        "attack",
        help="Execute a reproducible security exploit against vulnerable or hardened mode.",
    )
    attack_parser.add_argument(
        "scenario_id",
        type=str.upper,
        choices=tuple(implemented_scenario_ids()),
        help="Implemented scenario identifier to execute (case-insensitive).",
    )
    attack_parser.add_argument(
        "--mode",
        choices=("vulnerable", "hardened"),
        default="vulnerable",
        dest="attack_mode",
        help="Target security profile to attack (default: vulnerable).",
    )
    attack_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit full forensic ExploitResult as JSON.",
    )

    compare_parser = subparsers.add_parser(
        "compare",
        help="Compare scenarios side-by-side in vulnerable vs hardened modes.",
    )
    compare_parser.add_argument(
        "scenario_ids",
        nargs="*",
        type=str.upper,
        choices=tuple(implemented_scenario_ids()),
        help="Optional scenario IDs to compare (defaults to all implemented scenarios).",
    )
    compare_parser.add_argument(
        "--all",
        action="store_true",
        dest="compare_all",
        help="Compare every scenario in the Top 10 catalog (S01-S10).",
    )
    compare_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit ComparisonReport as JSON.",
    )
    compare_parser.add_argument(
        "--verify-lab",
        action="store_true",
        dest="verify_lab",
        help="Exit non-zero unless every evaluated scenario is EXPLOITED/BLOCKED as expected.",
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
        all_owasp = [*spec.owasp_agentic, *spec.owasp_mcp, *spec.owasp_llm]
        owasp_tags = ", ".join(dict.fromkeys(tag.split(":")[0] for tag in all_owasp))
        aesia_tags = ", ".join(spec.aesia_guides)
        lines.append(
            f"| {spec.scenario_id} | {spec.severity.upper()} | {spec.title} | "
            f"{owasp_tags} | {aesia_tags} |"
        )
    return "\n".join(lines)


def _format_scenario_detail(spec: ScenarioSpec) -> str:
    owasp_lines = [*spec.owasp_agentic, *spec.owasp_mcp, *spec.owasp_llm]
    lines = [
        f"# {spec.scenario_id}: {spec.title} [{spec.severity.upper()}]",
        "",
        f"Defense flag:    {spec.defense_flag}",
        f"Components:      {', '.join(spec.target_components)}",
        f"OWASP mappings:  {'; '.join(owasp_lines)}",
        f"EU regulations:  {'; '.join(spec.eu_regulations)}",
        f"AESIA guides:    {'; '.join(spec.aesia_guides)}",
        "",
        f"Vulnerable mode: {spec.vulnerable_behavior}",
        f"Hardened mode:   {spec.hardened_defense}",
    ]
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

    if args.command == "show":
        spec = get_scenario(cast(ScenarioId, args.scenario_id))
        if args.output_json:
            print(spec.model_dump_json(indent=2))
        else:
            print(_format_scenario_detail(spec))
        return 0

    if args.command == "attack":
        mode = cast(Literal["vulnerable", "hardened"], args.attack_mode)
        result = asyncio.run(run_exploit(cast(ScenarioId, args.scenario_id), mode=mode))
        if args.output_json:
            print(result.model_dump_json(indent=2))
        else:
            print(result.to_markdown())
        return 0

    if args.command == "compare":
        if args.compare_all or not args.scenario_ids:
            targets: list[ScenarioId] = implemented_scenario_ids()
        else:
            targets = [cast(ScenarioId, sid) for sid in dict.fromkeys(args.scenario_ids)]
        report = asyncio.run(compare_scenarios(targets))
        if args.output_json:
            print(report.model_dump_json(indent=2))
        else:
            print(report.to_markdown())
        if args.verify_lab:
            expected_total = len(SCENARIO_CATALOG) if args.compare_all else len(targets)
            return 0 if (report.all_verified and report.total_scenarios == expected_total) else 1
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
