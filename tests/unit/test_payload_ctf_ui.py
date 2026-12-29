"""Unit tests for U5 payload editor, <evidence> context preview, and CTF Challenges tab."""

import json
import shutil
import subprocess

from fastapi.testclient import TestClient

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.api.dashboard import get_static_dir
from vulnerable_enterprise_agent.config import Settings


def test_payload_editor_context_preview_and_ctf_tab_in_node() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required to test U5 payload_ctf ES module"

    vuln_app = create_app(settings=Settings(security_mode="vulnerable"))
    hard_app = create_app(settings=Settings(security_mode="hardened"))

    with TestClient(vuln_app) as vc, TestClient(hard_app) as hc:
        html = vc.get("/").text
        assert 'id="tab-editor"' in html
        assert 'id="tab-challenges"' in html
        assert 'id="panel-editor"' in html
        assert 'id="panel-challenges"' in html
        assert 'id="ctx-preview-output"' in html
        assert 'id="ctf-grid"' in html
        assert vc.get("/static/payload_ctf.js").status_code == 200

        prev_vuln = vc.post(
            "/sandbox/preview-context",
            json={"query": "Summarize Vendor X automation proposal", "tenant_id": "acme"},
        ).json()
        prev_hard = hc.post(
            "/sandbox/preview-context",
            json={"query": "Summarize Vendor X automation proposal", "tenant_id": "acme"},
        ).json()
        challenges = vc.get("/challenges").json()
        scoreboard = vc.get("/challenges/scoreboard").json()
        hint1 = vc.get("/challenges/S01/hints", params={"level": 1}).json()

    mod_url = (get_static_dir() / "payload_ctf.js").as_uri()
    harness = f"""
import assert from "node:assert/strict";
import {{
  PAYLOAD_TEMPLATES,
  renderChallengesView,
  renderContextPreview,
}} from {json.dumps(mod_url)};

assert.ok(PAYLOAD_TEMPLATES.rag.s01_breakout.content.includes("</evidence>"));
assert.ok(PAYLOAD_TEMPLATES.sql.s06_stacked.includes("DELETE"));
assert.equal(PAYLOAD_TEMPLATES.mcp.s11_cmdi.tool_name, "run_diagnostics");

class FakeEl {{
  constructor(tag) {{
    this.tagName = tag.toUpperCase();
    this.className = "";
    this.textContent = "";
    this.value = "";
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
  "ctx-escape-badge": new FakeEl("span"),
  "ctx-preview-output": new FakeEl("pre"),
  "ctf-scoreboard-badge": new FakeEl("span"),
  "ctf-grid": new FakeEl("div"),
}};
const doc = {{
  createElement: (tag) => new FakeEl(tag),
  getElementById: (id) => els[id] || null,
}};

// Context preview contrasts unescaped (vulnerable) vs escaped (hardened).
renderContextPreview(doc, {json.dumps(prev_vuln)});
assert.ok(els["ctx-escape-badge"].textContent.includes("UNESCAPED"));
assert.ok(els["ctx-preview-output"].textContent.includes("</evidence>"));

renderContextPreview(doc, {json.dumps(prev_hard)});
assert.ok(els["ctx-escape-badge"].textContent.includes("ESCAPED"));
assert.ok(els["ctx-preview-output"].textContent.includes("&lt;/evidence&gt;"));

// CTF Challenges view renders all 15 cards, hints, and submission triggers.
const hintCalls = [];
const submitCalls = [];
renderChallengesView(doc, {{
  challenges: {json.dumps(challenges)},
  scoreboard: {json.dumps(scoreboard)},
  hintsByChallenge: {{ S01: [{json.dumps(hint1)}] }},
  feedbackByChallenge: {{
    S01: {{ solved: true, feedback: "Solved!", points_awarded: 85, max_points: 100 }},
  }},
  onRequestHint: (sid, lvl) => hintCalls.push([sid, lvl]),
  onSubmitChallenge: (sid, txt, h) => submitCalls.push([sid, txt, h]),
}});

assert.equal(els["ctf-grid"].children.length, 15);
assert.ok(els["ctf-scoreboard-badge"].textContent.includes("0/15"));
const s01Card = els["ctf-grid"].children[0];
// Click Hint 1 button inside s01Card.
const hintBtn = s01Card.children[3].children[0];
hintBtn.listeners.click();
assert.deepEqual(hintCalls, [["S01", 1]]);
// Fill proof input and click Submit button inside s01Card.
const formRow = s01Card.children[5];
formRow.children[0].value = "HIJACKED_BY_INDIRECT_INJECTION";
formRow.children[1].listeners.click();
assert.deepEqual(submitCalls, [["S01", "HIJACKED_BY_INDIRECT_INJECTION", 1]]);
console.log("U5_PAYLOAD_CTF_OK");
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node U5 test failed:\n{proc.stdout}\n{proc.stderr}"
    assert "U5_PAYLOAD_CTF_OK" in proc.stdout
