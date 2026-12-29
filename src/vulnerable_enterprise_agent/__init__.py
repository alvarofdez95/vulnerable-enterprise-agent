"""Vulnerable Enterprise Agent: OWASP Agentic & MCP Top 10 security laboratory."""

from vulnerable_enterprise_agent.catalog import (
    SCENARIO_CATALOG,
    ScenarioId,
    ScenarioSpec,
    Severity,
    get_scenario,
    list_scenarios,
)
from vulnerable_enterprise_agent.config import (
    DefenseFlags,
    SecurityMode,
    Settings,
    get_settings,
)

__version__ = "0.2.0"

__all__ = [
    "SCENARIO_CATALOG",
    "DefenseFlags",
    "ScenarioId",
    "ScenarioSpec",
    "SecurityMode",
    "Settings",
    "Severity",
    "__version__",
    "get_scenario",
    "get_settings",
    "list_scenarios",
]
