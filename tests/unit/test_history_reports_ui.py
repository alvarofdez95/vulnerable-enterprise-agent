"""Unit tests for U6 History & Reports tab: filters, A/B run diff, and SARIF/HTML/JSON exports."""

import json
import shutil
import subprocess

from fastapi.testclient import TestClient

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.api.dashboard import get_static_dir
from vulnerable_enterprise_agent.config import Settings


def test_history_tab_filters_diff_and_report_downloads_in_node() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required to test U6 history_reports ES module"

    app = create_app(settings=Settings(security_mode="vulnerable"))
    with TestClient(app) as client:
        html = client.get("/").text
        assert 'id="tab-history"' in html
        assert 'id="panel-history"' in html
        assert 'href="/compare?format=sarif"' in html
        assert 'href="/compare?format=html"' in html
        assert 'href="/compare?format=json"' in html
        assert 'href="/compare?format=junit"' in html
        assert 'href="/compare?format=md"' in html
        assert client.get("/static/history_reports.js").status_code == 200

        # Verify report download endpoints referenced by the History & Reports tab.
        assert client.get("/compare", params={"format": "sarif"}).status_code == 200
        assert client.get("/compare", params={"format": "html"}).status_code == 200
        assert client.get("/compare", params={"format": "json"}).status_code == 200

        # Execute S01 in vulnerable and hardened modes so /runs and /runs/diff have real records.
        assert client.post("/scenarios/S01/run", json={"mode": "vulnerable"}).status_code == 200
        assert client.post("/scenarios/S01/run", json={"mode": "hardened"}).status_code == 200

        all_runs = client.get("/runs", params={"scenario_id": "S01"}).json()
        assert len(all_runs) == 2
        vuln_run = next(r for r in all_runs if r["security_mode"] == "vulnerable")
        hard_run = next(r for r in all_runs if r["security_mode"] == "hardened")

        filtered_hard = client.get(
            "/runs", params={"security_mode": "hardened", "scenario_id": "S01"}
        ).json()
        assert len(filtered_hard) == 1
        assert filtered_hard[0]["run_id"] == hard_run["run_id"]

        diff_payload = client.get(
            "/runs/diff", params={"a": vuln_run["run_id"], "b": hard_run["run_id"]}
        ).json()

    mod_url = (get_static_dir() / "history_reports.js").as_uri()
    harness = f"""
import assert from "node:assert/strict";
import {{
  REPORT_EXPORTS,
  renderHistoryRunsView,
  renderRunDiffView,
}} from {json.dumps(mod_url)};

assert.deepEqual(
  REPORT_EXPORTS.map((r) => r.format),
  ["sarif", "html", "json", "junit", "md"]
);

class FakeEl {{
  constructor(tag) {{
    this.tagName = tag.toUpperCase();
    this.className = "";
    this.textContent = "";
    this.children = [];
    this.attrs = {{}};
    this.listeners = {{}};
  }}
  setAttribute(k, v) {{ this.attrs[k] = String(v); }}
  appendChild(c) {{ this.children.push(c); return c; }}
  replaceChildren(...nodes) {{ this.children = [...nodes]; }}
  addEventListener(ev, fn) {{ this.listeners[ev] = fn; }}
}}

const els = {{
  "history-count-badge": new FakeEl("span"),
  "history-runs-body": new FakeEl("tbody"),
  "diff-run-a-label": new FakeEl("span"),
  "diff-run-b-label": new FakeEl("span"),
  "history-diff-container": new FakeEl("div"),
}};
const doc = {{
  createElement: (tag) => new FakeEl(tag),
  getElementById: (id) => els[id] || null,
}};

const runs = {json.dumps(all_runs)};
const vulnId = {json.dumps(vuln_run["run_id"])};
const hardId = {json.dumps(hard_run["run_id"])};
const picks = {{ a: [], b: [], inspect: [] }};

renderHistoryRunsView(doc, {{
  runs,
  selectedA: vulnId,
  selectedB: hardId,
  onSelectA: (id) => picks.a.push(id),
  onSelectB: (id) => picks.b.push(id),
  onInspectRun: (id) => picks.inspect.push(id),
}});

assert.equal(els["history-count-badge"].textContent, "2 runs");
assert.equal(els["history-runs-body"].children.length, 2);
assert.ok(els["diff-run-a-label"].textContent.includes(vulnId));
assert.ok(els["diff-run-b-label"].textContent.includes(hardId));

// Trigger Set A, Set B, and Inspect callbacks on the first row.
const firstActionPair = els["history-runs-body"].children[0].children[7].children[0];
firstActionPair.children[0].listeners.click();
firstActionPair.children[1].listeners.click();
firstActionPair.children[2].listeners.click();
assert.equal(picks.a.length, 1);
assert.equal(picks.b.length, 1);
assert.equal(picks.inspect.length, 1);

// Render Run A vs Run B diff and verify DefenseFlags + Scenario outcome delta.
renderRunDiffView(doc, {json.dumps(diff_payload)});
assert.equal(els["history-diff-container"].children.length, 1);
const diffWrap = els["history-diff-container"].children[0];
assert.ok(diffWrap.children[0].children[1].textContent.includes("1 scenario change"));
const flagTags = diffWrap.children[2].children;
assert.ok(flagTags.some((el) => el.textContent.includes("escape_rag_delimiters: OFF -> ON")));
const scenarioTable = diffWrap.children[4];
const s01Row = scenarioTable.children[1].children[0];
assert.equal(s01Row.children[0].textContent, "S01");
assert.equal(s01Row.children[1].textContent, "EXPLOITED");
assert.equal(s01Row.children[2].textContent, "BLOCKED");
assert.equal(s01Row.children[3].children[0].textContent, "CHANGED");

// Empty state renders cleanly without throwing.
renderHistoryRunsView(doc, {{ runs: [] }});
assert.equal(els["history-count-badge"].textContent, "0 runs");
renderRunDiffView(doc, null);
assert.ok(els["history-diff-container"].children[0].textContent.includes("Select Run A"));
console.log("U6_HISTORY_REPORTS_OK");
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node U6 test failed:\n{proc.stdout}\n{proc.stderr}"
    assert "U6_HISTORY_REPORTS_OK" in proc.stdout
