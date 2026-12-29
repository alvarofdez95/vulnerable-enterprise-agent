"""Unit and integration tests for F3 SQLite run history, profile diffing, API, and CLI."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.cli import main
from vulnerable_enterprise_agent.config import DefenseFlags, Settings
from vulnerable_enterprise_agent.exploits import compare_scenarios, run_exploit
from vulnerable_enterprise_agent.storage import RunHistoryStore

REPO_ROOT = Path(__file__).resolve().parents[2]


async def test_sqlite_history_store_persists_across_reopen_and_diffs_profiles(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "subdir" / "history.db"
    store = RunHistoryStore(db_file)
    try:
        vuln_res = await run_exploit("S06", mode="vulnerable")
        hard_res = await run_exploit("S06", mode="hardened")
        rec_vuln = store.record_exploit(vuln_res, defenses=DefenseFlags.all_disabled())
        rec_hard = store.record_exploit(hard_res, defenses=DefenseFlags.all_enabled())

        comp = await compare_scenarios(["S01", "S06"])
        rec_comp = store.record_comparison(
            comp,
            security_mode="hardened",
            defenses=DefenseFlags.all_enabled(),
        )
    finally:
        store.close()

    # Reopen from disk to prove real SQLite persistence.
    reopened = RunHistoryStore(db_file)
    try:
        listed = reopened.list_runs()
        assert len(listed) == 3
        assert listed[0].run_id == rec_comp.run_id
        assert len(reopened.list_runs(kind="exploit", scenario_id="S06")) == 2
        assert len(reopened.list_runs(security_mode="vulnerable")) == 1

        loaded = reopened.get_run(rec_vuln.run_id)
        assert loaded is not None
        assert loaded.payload["status"] == "EXPLOITED"
        assert reopened.get_run("missing-id") is None

        diff = reopened.diff_runs(rec_vuln.run_id, rec_hard.run_id)
        assert len(diff.defense_changes) == 15
        assert diff.defense_changes["use_ast_sql_guard_and_read_only"] == {
            "a": False,
            "b": True,
        }
        assert diff.changed_scenarios_count == 1
        assert diff.scenario_diffs[0].scenario_id == "S06"
        assert diff.scenario_diffs[0].status_a == "EXPLOITED"
        assert diff.scenario_diffs[0].status_b == "BLOCKED"
        assert diff.scenario_diffs[0].changed is True

        # Comparison run diffing also parses rows cleanly.
        comp_diff = reopened.diff_runs(rec_comp.run_id, rec_comp.run_id)
        assert comp_diff.changed_scenarios_count == 0
        assert len(comp_diff.scenario_diffs) == 2

        with pytest.raises(KeyError):
            reopened.diff_runs("nope", rec_hard.run_id)
        with pytest.raises(KeyError):
            reopened.diff_runs(rec_vuln.run_id, "nope")

        assert reopened.clear() == 3
        assert reopened.list_runs() == []
    finally:
        reopened.close()


def test_api_runs_endpoints_diff_and_reset_history_flag(tmp_path: Path) -> None:
    db_file = tmp_path / "api-history.db"
    app = create_app(settings=Settings(security_mode="vulnerable", history_db_path=str(db_file)))

    with TestClient(app) as client:
        assert client.post("/scenarios/S01/run", json={"mode": "vulnerable"}).status_code == 200
        assert client.post("/scenarios/S01/run", json={"mode": "hardened"}).status_code == 200
        assert client.get("/compare").status_code == 200

        runs_resp = client.get("/runs")
        assert runs_resp.status_code == 200
        runs = runs_resp.json()
        assert len(runs) == 3

        exploit_runs = client.get("/runs", params={"kind": "exploit", "scenario_id": "S01"}).json()
        assert len(exploit_runs) == 2
        hard_id = exploit_runs[0]["run_id"]
        vuln_id = exploit_runs[1]["run_id"]

        detail = client.get(f"/runs/{vuln_id}")
        assert detail.status_code == 200
        assert detail.json()["payload"]["status"] == "EXPLOITED"
        assert client.get("/runs/nonexistent").status_code == 404

        diff_resp = client.get("/runs/diff", params={"a": vuln_id, "b": hard_id})
        assert diff_resp.status_code == 200
        diff_data = diff_resp.json()
        assert diff_data["changed_scenarios_count"] == 1
        assert diff_data["defense_changes"]["escape_rag_delimiters"] == {"a": False, "b": True}
        assert client.get("/runs/diff", params={"a": "bad", "b": hard_id}).status_code == 404

        # Plain POST /reset preserves persisted run history.
        keep_reset = client.post("/reset")
        assert keep_reset.status_code == 200
        assert keep_reset.json()["history_cleared"] is False
        assert len(client.get("/runs").json()) == 3

        # POST /reset?history=true wipes SQLite history cleanly.
        wipe_reset = client.post("/reset", params={"history": "true"})
        assert wipe_reset.status_code == 200
        assert wipe_reset.json()["history_cleared"] is True
        assert wipe_reset.json()["history_deleted_count"] == 3
        assert client.get("/runs").json() == []


def test_cli_history_list_diff_clear_and_docker_volume(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_file = tmp_path / "cli-history.db"
    monkeypatch.setenv("HISTORY_DB_PATH", str(db_file))

    assert main(["attack", "S06", "--mode", "vulnerable"]) == 0
    assert main(["attack", "S06", "--mode", "hardened"]) == 0
    capsys.readouterr()

    assert main(["history", "--json"]) == 0
    runs = json.loads(capsys.readouterr().out)
    assert len(runs) == 2

    assert main(["history"]) == 0
    table_out = capsys.readouterr().out
    assert "Run History (2 runs)" in table_out

    run_b = runs[0]["run_id"]
    run_a = runs[1]["run_id"]
    assert main(["history", "--diff", run_a, run_b]) == 0
    diff_out = capsys.readouterr().out
    assert "Scenario outcome changes:** 1" in diff_out
    assert "| S06 | `EXPLOITED` | `BLOCKED` | YES |" in diff_out

    assert main(["history", "--diff", run_a, run_b, "--json"]) == 0
    diff_json = json.loads(capsys.readouterr().out)
    assert diff_json["changed_scenarios_count"] == 1

    assert main(["history", "--diff", "missing", run_b]) == 1
    assert "History diff error" in capsys.readouterr().out

    assert main(["history", "--clear", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["deleted"] == 2
    assert main(["history", "--clear"]) == 0
    assert "Cleared 0 history run(s)." in capsys.readouterr().out

    # Verify Docker Compose mounts persistent volume for SQLite history.
    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "lab_history:/data/history" in compose
    assert "HISTORY_DB_PATH:" in compose
