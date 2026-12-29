"""Unit tests for F5 DefenseFlags isolation, documented dependencies, and interference checks."""

import json

import pytest

from vulnerable_enterprise_agent.cli import main
from vulnerable_enterprise_agent.config import DefenseFlags
from vulnerable_enterprise_agent.exploits import (
    DOCUMENTED_FLAG_DEPENDENCIES,
    evaluate_defense_matrix,
)


async def test_each_defense_flag_blocks_exact_scenario_and_only_documented_deps() -> None:
    report = await evaluate_defense_matrix()

    assert report.all_clean is True
    assert report.interferences == []
    assert report.undocumented_spillovers == []
    assert len(report.rows) == len(DefenseFlags.model_fields)
    # 1 baseline + 15 single-flag + 1 all_enabled + 15 leave-one-out ablation = 32 profiles.
    assert report.combinations_evaluated == 32

    for row in report.rows:
        assert row.missing_primary is False, f"{row.flag_name} missed {row.primary_scenario}"
        assert row.unexpected_blocked == [], (
            f"{row.flag_name} unexpectedly blocked {row.unexpected_blocked}"
        )
        assert row.interference_detected is False
        assert row.passed is True
        expected_deps = set(DOCUMENTED_FLAG_DEPENDENCIES.get(row.flag_name, ()))
        assert set(row.blocked_scenarios) == {row.primary_scenario, *expected_deps}

    md = report.to_markdown()
    assert "# DefenseFlags Isolation & Interference Matrix" in md
    assert "Matrix status:** PASS" in md


async def test_exhaustive_subset_combinations_and_unknown_flag_validation() -> None:
    subset = [
        "escape_rag_delimiters",
        "use_ast_sql_guard_and_read_only",
        "redact_spanish_pii",
    ]
    report = await evaluate_defense_matrix(subset)
    assert report.all_clean is True
    # 2^3 = 8 combinations: 1 baseline + 3 singletons + 3 pairs + 1 triple.
    assert report.combinations_evaluated == 8
    assert report.interferences == []

    with pytest.raises(ValueError, match="Unknown DefenseFlags"):
        await evaluate_defense_matrix(["nonexistent_flag"])


def test_cli_matrix_command_all_subset_and_error(capsys: pytest.CaptureFixture[str]) -> None:
    rc_subset = main(
        [
            "matrix",
            "--flags",
            "escape_rag_delimiters,sanitize_mcp_command_args",
            "--verify",
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert rc_subset == 0
    assert payload["all_clean"] is True
    assert payload["combinations_evaluated"] == 4

    rc_md = main(["matrix", "--flags", "protect_system_prompt_leakage"])
    md_out = capsys.readouterr().out
    assert rc_md == 0
    assert "protect_system_prompt_leakage" in md_out
    assert "S13" in md_out

    rc_err = main(["matrix", "--flags", "unknown_flag"])
    assert rc_err == 1
    assert "Matrix error" in capsys.readouterr().out
