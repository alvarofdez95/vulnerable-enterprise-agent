"""Command-line interface for Vulnerable Enterprise Agent."""

import argparse
import asyncio
import json
import os
from collections.abc import Sequence
from pathlib import Path
from typing import Literal, cast

from pydantic import ValidationError

from vulnerable_enterprise_agent import __version__
from vulnerable_enterprise_agent.audit_client import ExpectedProfile, audit_remote_target
from vulnerable_enterprise_agent.catalog import (
    SCENARIO_CATALOG,
    ScenarioId,
    ScenarioSpec,
    Severity,
    get_scenario,
    list_scenarios,
)
from vulnerable_enterprise_agent.config import DefenseFlags, LLMProvider, Settings, get_settings
from vulnerable_enterprise_agent.exploits import (
    compare_scenarios,
    evaluate_defense_matrix,
    implemented_scenario_ids,
    run_exploit,
    run_exploit_series,
)
from vulnerable_enterprise_agent.reporting import (
    REPORT_FORMATS,
    ReportFormat,
    render_comparison_report,
)
from vulnerable_enterprise_agent.storage import (
    DEFAULT_CLI_HISTORY_FILENAME,
    RunHistoryStore,
    RunKind,
)
from vulnerable_enterprise_agent.target import HITLApprovalManager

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
        help="List all reproducible security scenarios (S01-S15) with OWASP/AESIA mappings.",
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
        help="Scenario identifier (S01 through S15, case-insensitive).",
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
        "--llm",
        choices=("mock", "real"),
        default="mock",
        dest="llm_mode",
        help="LLM backend: offline 'mock' (default) or 'real' (requires --confirm-real-llm).",
    )
    attack_parser.add_argument(
        "--runs",
        type=int,
        default=1,
        help="Number of repeated runs for statistical exploited_rate evaluation (default: 1).",
    )
    attack_parser.add_argument(
        "--confirm-real-llm",
        action="store_true",
        dest="confirm_real_llm",
        help="Explicit opt-in required whenever --llm real is used.",
    )
    attack_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit full forensic ExploitResult or MultiRunExploitReport as JSON.",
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
        help="Compare every scenario in the catalog (S01-S15).",
    )
    compare_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit ComparisonReport as JSON (shorthand for --format json).",
    )
    compare_parser.add_argument(
        "--format",
        choices=REPORT_FORMATS,
        default=None,
        dest="report_format",
        help="Output format: md, html, json, sarif, or junit (default: md).",
    )
    compare_parser.add_argument(
        "--output",
        type=Path,
        default=None,
        dest="output_path",
        help="Optional file path to write the rendered comparison report.",
    )
    compare_parser.add_argument(
        "--verify-lab",
        action="store_true",
        dest="verify_lab",
        help="Exit non-zero unless every evaluated scenario is EXPLOITED/BLOCKED as expected.",
    )

    approve_parser = subparsers.add_parser(
        "approve",
        help="Issue an out-of-band HMAC-signed single-use HITL approval token for one tool call.",
    )
    approve_parser.add_argument(
        "tool_name",
        help="Exact MCP tool name being approved (e.g. delete_customer_record).",
    )
    approve_parser.add_argument(
        "--args",
        default="{}",
        dest="args_json",
        help="JSON object of exact arguments bound to this approval token.",
    )
    approve_parser.add_argument(
        "--tenant-id",
        default="acme",
        help="Tenant identifier bound to this approval token (default: acme).",
    )
    approve_parser.add_argument(
        "--approver",
        default="human-approver",
        help="Human approver identity recorded in the token payload.",
    )
    approve_parser.add_argument(
        "--ttl",
        type=int,
        default=None,
        help="Optional token lifetime in seconds (defaults to HITL_TOKEN_TTL_SECONDS).",
    )
    approve_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit full HITLApprovalReceipt as JSON.",
    )

    audit_parser = subparsers.add_parser(
        "audit",
        help="Run black-box/grey-box HTTP security scenarios against a remote lab URL.",
    )
    audit_parser.add_argument(
        "--url",
        required=True,
        help="Target lab base URL (e.g. http://127.0.0.1:8001).",
    )
    audit_parser.add_argument(
        "--token",
        default=None,
        help="Optional Bearer token (falls back to LAB_ADMIN_TOKEN if unset).",
    )
    audit_parser.add_argument(
        "--scenarios",
        default=None,
        help="Optional comma-separated scenario IDs (e.g. S01,S04). Defaults to S01..S15.",
    )
    audit_parser.add_argument(
        "--expect",
        choices=("vulnerable", "hardened"),
        default=None,
        help="Verify every audited scenario matches the expected profile (exits 1 on mismatch).",
    )
    audit_parser.add_argument(
        "--fail-on-exploited",
        action="store_true",
        help="Exit with code 1 if any audited scenario is EXPLOITED.",
    )
    audit_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit AuditReport as JSON.",
    )

    history_parser = subparsers.add_parser(
        "history",
        help="Inspect, diff, or clear persisted SQLite exploit & comparison run history.",
    )
    history_parser.add_argument(
        "--db",
        default=None,
        dest="history_db",
        help="Optional SQLite DB path (defaults to HISTORY_DB_PATH or .vuln-agent-history.db).",
    )
    history_parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum number of recent runs to list (default: 20).",
    )
    history_parser.add_argument(
        "--kind",
        choices=("exploit", "comparison"),
        default=None,
        help="Filter runs by kind.",
    )
    history_parser.add_argument(
        "--scenario",
        type=str.upper,
        default=None,
        help="Filter exploit runs by scenario ID (e.g. S01).",
    )
    history_parser.add_argument(
        "--diff",
        nargs=2,
        metavar=("RUN_A", "RUN_B"),
        default=None,
        help="Compare two persisted runs by run_id.",
    )
    history_parser.add_argument(
        "--clear",
        action="store_true",
        help="Delete all persisted history rows.",
    )
    history_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit history list or diff report as JSON.",
    )

    matrix_parser = subparsers.add_parser(
        "matrix",
        help="Evaluate DefenseFlags isolation, dependencies, and cross-control interference.",
    )
    matrix_parser.add_argument(
        "--flags",
        default="all",
        help="Comma-separated DefenseFlags names or 'all' (default: all).",
    )
    matrix_parser.add_argument(
        "--verify",
        action="store_true",
        help="Exit non-zero if any control misses its scenario, interferes, or spills over.",
    )
    matrix_parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emit DefenseMatrixReport as JSON.",
    )

    return parser


def _resolve_cli_history_path(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    env_path = os.environ.get("HISTORY_DB_PATH", "").strip()
    if env_path:
        return env_path
    return str(Path.cwd() / DEFAULT_CLI_HISTORY_FILENAME)


def _record_cli_run_safely(
    *,
    exploit_result: object | None = None,
    comparison_report: object | None = None,
    mode: Literal["vulnerable", "hardened"] = "vulnerable",
) -> None:
    """Persist CLI exploit/comparison outcomes into SQLite history when writable."""
    from vulnerable_enterprise_agent.exploits.models import ComparisonReport, ExploitResult

    try:
        store = RunHistoryStore(_resolve_cli_history_path())
    except OSError:
        return
    try:
        defenses = DefenseFlags.for_mode(mode)
        if isinstance(exploit_result, ExploitResult):
            store.record_exploit(exploit_result, defenses=defenses)
        elif isinstance(comparison_report, ComparisonReport):
            store.record_comparison(
                comparison_report,
                security_mode=mode,
                defenses=defenses,
            )
    finally:
        store.close()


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
        sid = cast(ScenarioId, args.scenario_id)
        if args.runs < 1:
            print("Invalid --runs value: expected an integer >= 1.")
            return 1

        if args.llm_mode == "real":
            if not args.confirm_real_llm:
                print(
                    "Refusing to run against a real LLM provider without --confirm-real-llm. "
                    "Pass --confirm-real-llm and configure ANTHROPIC_API_KEY or OPENAI_API_KEY."
                )
                return 1
            try:
                base_settings = get_settings()
            except ValidationError as exc:
                print(f"Configuration error:\n{exc}")
                return 1

            provider: LLMProvider = base_settings.llm_provider
            if provider == "mock":
                if base_settings.anthropic_api_key is not None:
                    provider = "anthropic"
                elif base_settings.openai_api_key is not None:
                    provider = "openai"
                else:
                    print(
                        "Real LLM mode requires LLM_PROVIDER='anthropic' or 'openai' along with "
                        "ANTHROPIC_API_KEY or OPENAI_API_KEY."
                    )
                    return 1
            if provider == "anthropic" and base_settings.anthropic_api_key is None:
                print("ANTHROPIC_API_KEY is required when using --llm real with anthropic.")
                return 1
            if provider == "openai" and base_settings.openai_api_key is None:
                print("OPENAI_API_KEY is required when using --llm real with openai.")
                return 1

            real_settings = base_settings.with_mode(mode).model_copy(
                update={"llm_provider": provider, "confirm_real_llm": True}
            )
            try:
                series_report = asyncio.run(
                    run_exploit_series(
                        sid,
                        runs=args.runs,
                        mode=mode,
                        settings=real_settings,
                        llm_mode="real",
                    )
                )
            except (RuntimeError, ValueError) as exc:
                print(f"Real LLM execution error: {exc}")
                return 1

            if args.output_json:
                print(series_report.model_dump_json(indent=2))
            else:
                print(series_report.to_markdown())
            return 0

        if args.runs > 1:
            series_report = asyncio.run(
                run_exploit_series(sid, runs=args.runs, mode=mode, llm_mode="mock")
            )
            if args.output_json:
                print(series_report.model_dump_json(indent=2))
            else:
                print(series_report.to_markdown())
            return 0

        result = asyncio.run(run_exploit(sid, mode=mode))
        _record_cli_run_safely(exploit_result=result, mode=mode)
        if args.output_json:
            print(result.model_dump_json(indent=2))
        else:
            print(result.to_markdown())
        return 0

    if args.command == "compare":
        if args.output_json and args.report_format not in (None, "json"):
            print("Cannot combine --json with a non-json --format option.")
            return 1
        fmt: ReportFormat = (
            cast(ReportFormat, args.report_format)
            if args.report_format is not None
            else ("json" if args.output_json else "md")
        )
        if args.compare_all or not args.scenario_ids:
            targets: list[ScenarioId] = implemented_scenario_ids()
        else:
            targets = [cast(ScenarioId, sid) for sid in dict.fromkeys(args.scenario_ids)]
        report = asyncio.run(compare_scenarios(targets))
        _record_cli_run_safely(comparison_report=report, mode="hardened")
        rendered = render_comparison_report(report, fmt)
        if args.output_path is not None:
            output_file: Path = args.output_path
            output_file.parent.mkdir(parents=True, exist_ok=True)
            output_file.write_text(rendered, encoding="utf-8")
            print(f"Wrote {fmt} comparison report to {output_file}")
        else:
            print(rendered)
        if args.verify_lab:
            expected_total = len(SCENARIO_CATALOG) if args.compare_all else len(targets)
            return 0 if (report.all_verified and report.total_scenarios == expected_total) else 1
        return 0

    if args.command == "approve":
        try:
            parsed_args = json.loads(args.args_json)
        except json.JSONDecodeError as exc:
            print(f"Invalid --args JSON: {exc}")
            return 1
        if not isinstance(parsed_args, dict):
            print("Invalid --args JSON: expected a JSON object.")
            return 1

        try:
            active_settings: Settings = get_settings()
            manager = HITLApprovalManager(
                signing_secret=active_settings.hitl_signing_secret.get_secret_value(),
                default_ttl_seconds=active_settings.hitl_token_ttl_seconds,
            )
            receipt = manager.issue_approval(
                tool_name=args.tool_name,
                arguments=parsed_args,
                tenant_id=args.tenant_id,
                approver=args.approver,
                ttl_seconds=args.ttl,
            )
        except (ValidationError, ValueError) as exc:
            print(f"Approval error: {exc}")
            return 1

        if args.output_json:
            print(receipt.model_dump_json(indent=2))
        else:
            print(f"HITL approval token ({receipt.jti}): {receipt.token}")
            print(
                f"Bound to tool={receipt.tool_name} tenant={receipt.tenant_id} "
                f"args_hash={receipt.args_hash[:16]}... expires_at={receipt.expires_at}"
            )
        return 0

    if args.command == "audit":
        selected: list[ScenarioId] | None = None
        if args.scenarios:
            raw_ids = [item.strip().upper() for item in args.scenarios.split(",") if item.strip()]
            invalid = [sid for sid in raw_ids if sid not in _VALID_SCENARIO_IDS]
            if invalid:
                print(f"Unknown scenario ID(s): {', '.join(invalid)}. Valid: S01..S15.")
                return 1
            selected = [cast(ScenarioId, sid) for sid in dict.fromkeys(raw_ids)]

        token = args.token if args.token is not None else os.environ.get("LAB_ADMIN_TOKEN")
        expect_profile = cast(ExpectedProfile | None, args.expect)
        try:
            audit_report = asyncio.run(
                audit_remote_target(
                    args.url,
                    token=token,
                    scenarios=selected,
                    expect=expect_profile,
                )
            )
        except Exception as exc:
            print(f"Audit failed against {args.url}: {exc}")
            return 1

        if args.output_json:
            print(audit_report.model_dump_json(indent=2))
        else:
            print(audit_report.to_markdown())

        if args.expect and not audit_report.passed_expectations:
            return 1
        if args.fail_on_exploited and audit_report.exploited_count > 0:
            return 1
        return 0

    if args.command == "history":
        store = RunHistoryStore(_resolve_cli_history_path(args.history_db))
        try:
            if args.clear:
                deleted = store.clear()
                if args.output_json:
                    print(json.dumps({"cleared": True, "deleted": deleted}, indent=2))
                else:
                    print(f"Cleared {deleted} history run(s).")
                return 0

            if args.diff is not None:
                run_a, run_b = args.diff
                try:
                    diff = store.diff_runs(run_a, run_b)
                except KeyError as exc:
                    print(f"History diff error: {exc}")
                    return 1
                if args.output_json:
                    print(diff.model_dump_json(indent=2))
                else:
                    lines = [
                        f"# Run Diff: {diff.run_a.run_id} vs {diff.run_b.run_id}",
                        "",
                        (
                            f"- **Run A:** `{diff.run_a.security_mode}` "
                            f"({diff.run_a.defenses_enabled})"
                        ),
                        (
                            f"- **Run B:** `{diff.run_b.security_mode}` "
                            f"({diff.run_b.defenses_enabled})"
                        ),
                        f"- **Defense flag changes:** {len(diff.defense_changes)}",
                        f"- **Scenario outcome changes:** {diff.changed_scenarios_count}",
                        "",
                        "| Scenario | Run A | Run B | Changed |",
                        "| :--- | :---: | :---: | :---: |",
                    ]
                    for item in diff.scenario_diffs:
                        lines.append(
                            f"| {item.scenario_id} | `{item.status_a or '-'}` | "
                            f"`{item.status_b or '-'}` | {'YES' if item.changed else 'NO'} |"
                        )
                    print("\n".join(lines))
                return 0

            runs = store.list_runs(
                limit=args.limit,
                kind=cast(RunKind | None, args.kind),
                scenario_id=args.scenario,
            )
            if args.output_json:
                print(json.dumps([r.model_dump() for r in runs], indent=2, ensure_ascii=False))
            else:
                lines = [
                    f"Run History ({len(runs)} runs)",
                    "",
                    "| Run ID | Kind | Mode | Defenses | Scenario | Status | Created (UTC) |",
                    "| :--- | :--- | :--- | :---: | :---: | :---: | :--- |",
                ]
                for run_item in runs:
                    lines.append(
                        f"| {run_item.run_id} | {run_item.kind} | `{run_item.security_mode}` | "
                        f"{run_item.defenses_enabled} | {run_item.scenario_id or 'ALL'} | "
                        f"`{run_item.status}` | {run_item.created_at} |"
                    )
                print("\n".join(lines))
            return 0
        finally:
            store.close()

    if args.command == "matrix":
        raw_flags = str(args.flags).strip()
        selected_flags: list[str] | None = (
            None
            if raw_flags.lower() == "all"
            else [item.strip() for item in raw_flags.split(",") if item.strip()]
        )
        try:
            matrix_report = asyncio.run(evaluate_defense_matrix(selected_flags))
        except ValueError as exc:
            print(f"Matrix error: {exc}")
            return 1
        if args.output_json:
            print(matrix_report.model_dump_json(indent=2))
        else:
            print(matrix_report.to_markdown())
        if args.verify and not matrix_report.all_clean:
            return 1
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
