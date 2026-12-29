"""SQLite persistence for ExploitResult and ComparisonReport runs with profile diffing (F3)."""

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

from pydantic import BaseModel, Field

from vulnerable_enterprise_agent.catalog import ScenarioId
from vulnerable_enterprise_agent.config import DefenseFlags, SecurityMode
from vulnerable_enterprise_agent.exploits.models import ComparisonReport, ExploitResult

RunKind = Literal["exploit", "comparison"]
DEFAULT_CLI_HISTORY_FILENAME = ".vuln-agent-history.db"


class RunRecordSummary(BaseModel):
    """Metadata summary of a persisted exploit or comparison execution."""

    run_id: str
    kind: RunKind
    created_at: str
    security_mode: SecurityMode
    scenario_id: ScenarioId | None = None
    status: str
    defenses_enabled: str
    defenses: DefenseFlags


class RunRecord(RunRecordSummary):
    """Full persisted execution record including serialized ExploitResult or ComparisonReport."""

    payload: dict[str, Any] = Field(default_factory=dict)


class ScenarioStatusDiff(BaseModel):
    """Per-scenario status comparison between two persisted runs."""

    scenario_id: str
    status_a: str | None = None
    status_b: str | None = None
    changed: bool


class RunDiffReport(BaseModel):
    """Structured diff comparing two persisted lab runs (profile flags and scenario outcomes)."""

    run_a: RunRecordSummary
    run_b: RunRecordSummary
    defense_changes: dict[str, dict[str, bool]] = Field(default_factory=dict)
    scenario_diffs: list[ScenarioStatusDiff] = Field(default_factory=list)
    changed_scenarios_count: int = Field(default=0, ge=0)


def _extract_scenario_statuses(record: RunRecord) -> dict[str, str]:
    if record.kind == "exploit":
        sid = record.scenario_id or str(record.payload.get("scenario_id", ""))
        return {sid: str(record.payload.get("status", record.status))} if sid else {}

    statuses: dict[str, str] = {}
    for row in record.payload.get("rows", ()):
        if isinstance(row, dict) and "scenario_id" in row:
            sid = str(row["scenario_id"])
            vuln_s = str(row.get("vulnerable_status", "?"))
            hard_s = str(row.get("hardened_status", "?"))
            ver = "PASS" if row.get("verified") else "FAIL"
            statuses[sid] = f"{vuln_s}/{hard_s} ({ver})"
    return statuses


class RunHistoryStore:
    """SQLite-backed history store persisting ExploitResult and ComparisonReport snapshots."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS run_history (
                run_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                created_at TEXT NOT NULL,
                security_mode TEXT NOT NULL,
                scenario_id TEXT,
                status TEXT NOT NULL,
                defenses_enabled TEXT NOT NULL,
                defenses_json TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def _insert(
        self,
        *,
        run_id: str | None,
        kind: RunKind,
        security_mode: SecurityMode,
        scenario_id: ScenarioId | None,
        status: str,
        defenses: DefenseFlags,
        payload: dict[str, Any],
    ) -> RunRecord:
        rid = run_id or uuid.uuid4().hex[:12]
        created_at = datetime.now(UTC).isoformat()
        defenses_enabled = f"{defenses.enabled_count}/{defenses.total_controls}"
        self._conn.execute(
            """
            INSERT INTO run_history (
                run_id, kind, created_at, security_mode, scenario_id,
                status, defenses_enabled, defenses_json, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rid,
                kind,
                created_at,
                security_mode,
                scenario_id,
                status,
                defenses_enabled,
                defenses.model_dump_json(),
                json.dumps(payload, ensure_ascii=False),
            ),
        )
        self._conn.commit()
        return RunRecord(
            run_id=rid,
            kind=kind,
            created_at=created_at,
            security_mode=security_mode,
            scenario_id=scenario_id,
            status=status,
            defenses_enabled=defenses_enabled,
            defenses=defenses,
            payload=payload,
        )

    def record_exploit(
        self,
        result: ExploitResult,
        *,
        defenses: DefenseFlags,
        run_id: str | None = None,
    ) -> RunRecord:
        """Persist one ExploitResult with timestamp, active profile, and DefenseFlags."""
        return self._insert(
            run_id=run_id,
            kind="exploit",
            security_mode=result.security_mode,
            scenario_id=result.scenario_id,
            status=result.status,
            defenses=defenses,
            payload=result.model_dump(),
        )

    def record_comparison(
        self,
        report: ComparisonReport,
        *,
        security_mode: SecurityMode,
        defenses: DefenseFlags,
        run_id: str | None = None,
    ) -> RunRecord:
        """Persist one ComparisonReport with timestamp, active profile, and DefenseFlags."""
        status = "PASS" if report.all_verified else "FAIL"
        return self._insert(
            run_id=run_id,
            kind="comparison",
            security_mode=security_mode,
            scenario_id=None,
            status=status,
            defenses=defenses,
            payload=report.model_dump(),
        )

    @staticmethod
    def _row_to_summary(row: sqlite3.Row) -> RunRecordSummary:
        raw_sid = row["scenario_id"]
        return RunRecordSummary(
            run_id=str(row["run_id"]),
            kind=cast(RunKind, str(row["kind"])),
            created_at=str(row["created_at"]),
            security_mode=cast(SecurityMode, str(row["security_mode"])),
            scenario_id=cast(ScenarioId, str(raw_sid)) if raw_sid is not None else None,
            status=str(row["status"]),
            defenses_enabled=str(row["defenses_enabled"]),
            defenses=DefenseFlags.model_validate_json(str(row["defenses_json"])),
        )

    def list_runs(
        self,
        *,
        limit: int = 50,
        kind: RunKind | None = None,
        scenario_id: str | None = None,
        security_mode: SecurityMode | None = None,
    ) -> list[RunRecordSummary]:
        """List persisted runs ordered newest-first with optional filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if kind is not None:
            clauses.append("kind = ?")
            params.append(kind)
        if scenario_id is not None:
            clauses.append("scenario_id = ?")
            params.append(scenario_id.upper())
        if security_mode is not None:
            clauses.append("security_mode = ?")
            params.append(security_mode)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 500)))
        cursor = self._conn.execute(
            f"""
            SELECT run_id, kind, created_at, security_mode, scenario_id,
                   status, defenses_enabled, defenses_json
            FROM run_history
            {where_sql}
            ORDER BY rowid DESC
            LIMIT ?
            """,
            params,
        )
        return [self._row_to_summary(row) for row in cursor.fetchall()]

    def get_run(self, run_id: str) -> RunRecord | None:
        """Fetch a single persisted RunRecord by ID, or None if absent."""
        row = self._conn.execute(
            """
            SELECT run_id, kind, created_at, security_mode, scenario_id,
                   status, defenses_enabled, defenses_json, payload_json
            FROM run_history
            WHERE run_id = ?
            """,
            (run_id,),
        ).fetchone()
        if row is None:
            return None
        summary = self._row_to_summary(row)
        payload = json.loads(str(row["payload_json"]))
        return RunRecord(
            **summary.model_dump(),
            payload=payload if isinstance(payload, dict) else {"value": payload},
        )

    def diff_runs(self, run_id_a: str, run_id_b: str) -> RunDiffReport:
        """Compare DefenseFlags and scenario statuses between two persisted runs."""
        rec_a = self.get_run(run_id_a)
        if rec_a is None:
            raise KeyError(f"Run '{run_id_a}' not found in history.")
        rec_b = self.get_run(run_id_b)
        if rec_b is None:
            raise KeyError(f"Run '{run_id_b}' not found in history.")

        flags_a = rec_a.defenses.model_dump()
        flags_b = rec_b.defenses.model_dump()
        defense_changes: dict[str, dict[str, bool]] = {
            key: {"a": bool(flags_a[key]), "b": bool(flags_b[key])}
            for key in flags_a
            if flags_a[key] != flags_b[key]
        }

        statuses_a = _extract_scenario_statuses(rec_a)
        statuses_b = _extract_scenario_statuses(rec_b)
        all_scenarios = sorted(set(statuses_a.keys()) | set(statuses_b.keys()))
        scenario_diffs = [
            ScenarioStatusDiff(
                scenario_id=sid,
                status_a=statuses_a.get(sid),
                status_b=statuses_b.get(sid),
                changed=statuses_a.get(sid) != statuses_b.get(sid),
            )
            for sid in all_scenarios
        ]

        summary_a = RunRecordSummary(**rec_a.model_dump(exclude={"payload"}))
        summary_b = RunRecordSummary(**rec_b.model_dump(exclude={"payload"}))
        return RunDiffReport(
            run_a=summary_a,
            run_b=summary_b,
            defense_changes=defense_changes,
            scenario_diffs=scenario_diffs,
            changed_scenarios_count=sum(1 for item in scenario_diffs if item.changed),
        )

    def clear(self) -> int:
        """Delete all persisted run history rows and return the number deleted."""
        cursor = self._conn.execute("DELETE FROM run_history")
        self._conn.commit()
        return int(cursor.rowcount if cursor.rowcount is not None else 0)

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()
