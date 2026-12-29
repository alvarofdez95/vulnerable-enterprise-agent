"""Unit tests for U3 side-by-side comparison view, progress bar, and Copy as curl."""

import json
import shutil
import subprocess

from fastapi.testclient import TestClient

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.api.dashboard import get_static_dir
from vulnerable_enterprise_agent.config import Settings


def test_dashboard_exposes_side_by_side_markup_progress_and_curl_controls() -> None:
    app = create_app(settings=Settings(security_mode="hardened"))
    with TestClient(app) as client:
        index_resp = client.get("/")
        assert index_resp.status_code == 200
        html = index_resp.text
        assert 'id="comparison-card"' in html
        assert 'id="comparison-grid"' in html
        assert 'id="compare-progress"' in html
        assert 'id="compare-summary-badge"' in html
        assert 'id="btn-compare-run-all"' in html
        assert 'id="btn-pg-curl"' in html
        assert 'id="pg-curl-preview"' in html

        curl_js = client.get("/static/curl.js")
        assert curl_js.status_code == 200
        assert "javascript" in curl_js.headers["content-type"]
        assert "buildCurlCommand" in curl_js.text


def test_side_by_side_renderer_and_curl_builders_in_node() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required to execute U3 ES module tests"

    static_dir = get_static_dir()
    curl_url = (static_dir / "curl.js").as_uri()
    render_url = (static_dir / "render.js").as_uri()

    harness = f"""
import assert from "node:assert/strict";
import {{
  buildCurlCommand,
  buildPlaygroundCurl,
  buildScenarioCurl,
  copyTextToClipboard,
}} from {json.dumps(curl_url)};
import {{ renderSideBySideComparisonView }} from {json.dumps(render_url)};

// 1. Verify curl builders (GET, POST, single-quote escaping, Bearer token).
const getCurl = buildCurlCommand({{
  baseUrl: "http://127.0.0.1:8001/",
  method: "GET",
  path: "/health",
}});
assert.equal(getCurl, "curl -sS -X GET 'http://127.0.0.1:8001/health'");

const postCurl = buildScenarioCurl("http://127.0.0.1:8001", "S06", "hardened");
assert.ok(postCurl.includes("-X POST 'http://127.0.0.1:8001/scenarios/S06/run'"));
assert.ok(postCurl.includes('-d \\'{{"mode":"hardened"}}\\''));

const escapedCurl = buildPlaygroundCurl(
  "http://127.0.0.1:8001",
  "POST",
  "/sql/query",
  '{{"sql": "SELECT \\'a\\'"}}'
);
assert.ok(escapedCurl.includes("'\\\\''"));

let copiedText = "";
const copiedOk = await copyTextToClipboard(
  {{ clipboard: {{ writeText: async (t) => {{ copiedText = t; }} }} }},
  postCurl
);
assert.equal(copiedOk, true);
assert.equal(copiedText, postCurl);

// 2. Verify side-by-side rendering: two columns, diff highlight, evidence, progress, N/N summary.
class FakeEl {{
  constructor(tag) {{
    this.tagName = tag.toUpperCase();
    this.className = "";
    this.textContent = "";
    this.children = [];
    this.attrs = {{}};
    this.listeners = {{}};
    this.value = 0;
    this.max = 0;
  }}
  setAttribute(k, v) {{ this.attrs[k] = String(v); }}
  appendChild(c) {{ this.children.push(c); return c; }}
  replaceChildren(...nodes) {{ this.children = [...nodes]; }}
  addEventListener(ev, fn) {{ this.listeners[ev] = fn; }}
}}

const els = {{
  "compare-progress": new FakeEl("progress"),
  "compare-progress-text": new FakeEl("span"),
  "compare-summary-badge": new FakeEl("span"),
  "comparison-grid": new FakeEl("div"),
}};
const doc = {{
  createElement: (tag) => new FakeEl(tag),
  getElementById: (id) => els[id] || null,
}};

const copiedEvents = [];
renderSideBySideComparisonView(doc, {{
  scenarios: [
    {{ scenario_id: "S01", severity: "critical", title: "Indirect Prompt Injection" }},
    {{ scenario_id: "S06", severity: "critical", title: "SQL Injection" }},
  ],
  pairs: {{
    S01: {{
      vulnerable: {{
        scenario_id: "S01",
        status: "EXPLOITED",
        impact_summary: "Hijacked <script>alert(1)</script>",
        evidence_captured: {{ raw: "<img src=x onerror=alert(1)>" }},
      }},
      hardened: {{
        scenario_id: "S01",
        status: "BLOCKED",
        impact_summary: "Neutralized",
        mitigating_control: "escape_rag_delimiters",
        evidence_captured: {{ hijacked: false }},
      }},
    }},
    S06: {{
      vulnerable: {{
        scenario_id: "S06",
        status: "EXPLOITED",
        impact_summary: "SQLi deleted rows",
        evidence_captured: {{ rows: 3 }},
      }},
      hardened: {{
        scenario_id: "S06",
        status: "EXPLOITED",
        impact_summary: "Simulated regression",
        evidence_captured: {{ rows: 3 }},
      }},
    }},
  }},
  completed: 2,
  total: 2,
  baseUrl: "http://127.0.0.1:8001",
  onCopyCurl: (sid, mode, cmd) => copiedEvents.push([sid, mode, cmd]),
  onInspect: () => {{}},
}});

assert.equal(els["compare-progress"].value, 2);
assert.equal(els["compare-progress"].max, 2);
assert.equal(els["compare-progress-text"].textContent, "2/2 scenarios compared");
assert.ok(els["compare-summary-badge"].textContent.includes("1/2 CHECK"));
assert.equal(els["comparison-grid"].children.length, 2);

const rowS01 = els["comparison-grid"].children[0];
const rowS06 = els["comparison-grid"].children[1];
assert.ok(rowS01.className.includes("diff-highlight"));
assert.ok(rowS06.className.includes("diff-regression"));

// Trigger Copy as curl button in S01 vulnerable column.
const s01Cols = rowS01.children[1].children;
assert.equal(s01Cols.length, 2);
assert.equal(s01Cols[0].attrs["data-compare-col"], "vulnerable");
assert.equal(s01Cols[1].attrs["data-compare-col"], "hardened");
const vulnActions = s01Cols[0].children[s01Cols[0].children.length - 1];
const vulnCurlBtn = vulnActions.children[0];
vulnCurlBtn.listeners.click();
assert.equal(copiedEvents.length, 1);
assert.equal(copiedEvents[0][0], "S01");
assert.equal(copiedEvents[0][1], "vulnerable");
assert.ok(copiedEvents[0][2].includes("/scenarios/S01/run"));
console.log("U3_SIDE_BY_SIDE_OK");
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node U3 test failed:\n{proc.stdout}\n{proc.stderr}"
    assert "U3_SIDE_BY_SIDE_OK" in proc.stdout
