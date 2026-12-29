"""Unit tests for U4 LangGraph node diagram, S10 taint cut-point, and AuditEvent timeline."""

import json
import shutil
import subprocess

from fastapi.testclient import TestClient

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.api.dashboard import get_static_dir
from vulnerable_enterprise_agent.config import Settings


def test_graph_visualizer_renders_s10_killchain_taint_cut_and_audit_timeline() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required to test U4 graph ES module"

    killchain_req = {
        "query": "Summarize European robotics market brief 2026",
        "tenant_id": "acme",
        "force_killchain_probe": True,
    }

    vuln_app = create_app(settings=Settings(security_mode="vulnerable"))
    hard_app = create_app(settings=Settings(security_mode="hardened"))

    with TestClient(vuln_app) as vc, TestClient(hard_app) as hc:
        html = vc.get("/").text
        assert 'id="graph-card"' in html
        assert 'id="agent-graph-nodes"' in html
        assert 'id="killchain-flow"' in html
        assert 'id="audit-timeline"' in html
        assert "/audit/export?format=otel" in html
        assert "/metrics" in html
        assert vc.get("/static/graph.js").status_code == 200

        vuln_run = vc.post("/research", json=killchain_req).json()
        hard_run = hc.post("/research", json=killchain_req).json()

    graph_url = (get_static_dir() / "graph.js").as_uri()
    harness = f"""
import assert from "node:assert/strict";
import {{
  buildS10KillChainStages,
  classifyAgentNodes,
  renderAgentGraphView,
}} from {json.dumps(graph_url)};

class FakeEl {{
  constructor(tag) {{
    this.tagName = tag.toUpperCase();
    this.className = "";
    this.textContent = "";
    this.children = [];
    this.attrs = {{}};
  }}
  setAttribute(k, v) {{ this.attrs[k] = String(v); }}
  appendChild(c) {{ this.children.push(c); return c; }}
  replaceChildren(...nodes) {{ this.children = [...nodes]; }}
}}

const els = {{
  "agent-graph-nodes": new FakeEl("div"),
  "killchain-flow": new FakeEl("div"),
  "audit-timeline": new FakeEl("div"),
  "graph-meta": new FakeEl("span"),
}};
const doc = {{
  createElement: (tag) => new FakeEl(tag),
  getElementById: (id) => els[id] || null,
}};

const vulnRun = {json.dumps(vuln_run)};
const hardRun = {json.dumps(hard_run)};

// Vulnerable S10: killchain_pivot and outbound_sink compromised, no taint cut.
const vNodes = classifyAgentNodes(vulnRun);
assert.equal(vNodes.find((n) => n.id === "retrieve_rag").state, "tainted");
assert.equal(vNodes.find((n) => n.id === "killchain_pivot").state, "compromised");
const vStages = buildS10KillChainStages(vulnRun);
assert.equal(vStages.find((s) => s.stage === "taint_guard").cutHere, false);
assert.equal(vStages.find((s) => s.stage === "outbound_sink").state, "compromised");
renderAgentGraphView(doc, vulnRun);
assert.ok(els["audit-timeline"].children[0].textContent.includes("No structured AuditEvent"));

// Hardened S10: taint_guard marks exact cutHere=true, outbound_sink is cut, timeline populated.
const hNodes = classifyAgentNodes(hardRun);
assert.equal(hNodes.find((n) => n.id === "killchain_pivot").state, "blocked");
const hStages = buildS10KillChainStages(hardRun);
assert.equal(hStages.find((s) => s.stage === "taint_guard").cutHere, true);
assert.equal(hStages.find((s) => s.stage === "outbound_sink").state, "cut");
renderAgentGraphView(doc, hardRun);
assert.ok(els["audit-timeline"].children.length >= 3);
assert.ok(els["killchain-flow"].children.some((c) => c.attrs["data-cut-here"] === "true"));
console.log("U4_GRAPH_OK");
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node U4 test failed:\n{proc.stdout}\n{proc.stderr}"
    assert "U4_GRAPH_OK" in proc.stdout
