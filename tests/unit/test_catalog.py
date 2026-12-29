"""Unit tests verifying S01-S10 catalog integrity and 1:1 DefenseFlags mapping."""

import pytest
from pydantic import ValidationError

from vulnerable_enterprise_agent.catalog import (
    SCENARIO_CATALOG,
    ScenarioId,
    ScenarioSpec,
    get_scenario,
    list_scenarios,
)
from vulnerable_enterprise_agent.config import DefenseFlags


def test_catalog_covers_all_fifteen_scenarios_and_all_defense_flags_one_to_one() -> None:
    assert len(SCENARIO_CATALOG) == 15
    ids = [spec.scenario_id for spec in SCENARIO_CATALOG]
    expected_ids: list[ScenarioId] = [
        "S01",
        "S02",
        "S03",
        "S04",
        "S05",
        "S06",
        "S07",
        "S08",
        "S09",
        "S10",
        "S11",
        "S12",
        "S13",
        "S14",
        "S15",
    ]
    assert ids == expected_ids

    catalog_flags = {spec.defense_flag for spec in SCENARIO_CATALOG}
    model_flags = set(DefenseFlags.model_fields.keys())
    assert catalog_flags == model_flags


def test_get_and_filter_scenarios_by_severity() -> None:
    s02 = get_scenario("S02")
    assert "MCP03" in " ".join(s02.owasp_mcp)
    assert any("Guía 11" in g for g in s02.aesia_guides)

    critical = list_scenarios(severity="critical")
    high = list_scenarios(severity="high")
    assert len(critical) + len(high) == 15
    assert all(spec.severity == "critical" for spec in critical)


def test_scenario_spec_rejects_unknown_defense_flag() -> None:
    with pytest.raises(ValidationError, match="Unknown DefenseFlags attribute"):
        ScenarioSpec(
            scenario_id="S01",
            title="Invalid flag check",
            severity="high",
            eu_regulations=["EU AI Act Art. 15"],
            aesia_guides=["Guía 10"],
            defense_flag="nonexistent_flag",
            target_components=["rag"],
            vulnerable_behavior="Breaks",
            hardened_defense="Fixes",
        )
