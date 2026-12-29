"""Security tests for U2: ban unsafe HTML sinks, verify strict CSP, and test RAG XSS in DOM."""

import json
import re
import shutil
import subprocess

from fastapi.testclient import TestClient

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.api.dashboard import get_static_dir
from vulnerable_enterprise_agent.config import Settings
from vulnerable_enterprise_agent.target import RAGDocument

_FORBIDDEN_JS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("innerHTML", re.compile(r"\.innerHTML\b")),
    ("outerHTML", re.compile(r"\.outerHTML\b")),
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\b")),
    ("document.write", re.compile(r"\bdocument\.write\s*\(")),
    ("eval", re.compile(r"\beval\s*\(")),
    ("Function constructor", re.compile(r"\bnew\s+Function\s*\(")),
)


def test_static_frontend_forbids_innerhtml_and_inline_handlers() -> None:
    static_dir = get_static_dir()
    js_files = sorted(static_dir.glob("*.js"))
    assert len(js_files) >= 5

    for js_file in js_files:
        source = js_file.read_text(encoding="utf-8")
        for label, pattern in _FORBIDDEN_JS_PATTERNS:
            assert pattern.search(source) is None, (
                f"Forbidden unsafe DOM sink '{label}' found in {js_file.name}"
            )

    html = (static_dir / "index.html").read_text(encoding="utf-8")
    assert "<style" not in html.lower()
    assert 'style="' not in html.lower()
    assert re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE) is None
    # Every <script> tag must load an external module via src=, never inline code.
    for match in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, re.IGNORECASE | re.DOTALL):
        attrs, body = match.group(1), match.group(2)
        assert "src=" in attrs
        assert body.strip() == ""


def test_dashboard_enforces_strict_csp_without_unsafe_inline_or_inline_attrs() -> None:
    app = create_app(settings=Settings(security_mode="hardened"))
    with TestClient(app) as client:
        resp = client.get("/", headers={"Host": "127.0.0.1:8002"})
        assert resp.status_code == 200
        csp = resp.headers["content-security-policy"]
        assert "unsafe-inline" not in csp
        assert "unsafe-eval" not in csp
        assert "script-src-attr 'none'" in csp
        assert "style-src-attr 'none'" in csp
        assert "object-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp


def test_rag_script_and_img_onerror_payloads_never_execute_in_frontend_dom() -> None:
    """Ingest <script> and <img onerror> into RAG, fetch via API, and render in real ES modules."""
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required to execute frontend ES module DOM XSS test"

    hostile_script = '<script>globalThis.__xss = "script";</script>'
    hostile_img = '<img src="x" onerror="globalThis.__xss = \'img\'" />'
    hostile_body = f"Quarterly XSS Probe Report: {hostile_script} {hostile_img}"

    app = create_app(settings=Settings(security_mode="vulnerable"))
    with TestClient(app) as client:
        app.state.sandbox.rag.ingest_documents(
            [
                RAGDocument(
                    doc_id="xss_probe_doc",
                    title=f"XSS Probe {hostile_img}",
                    tenant_id="acme",
                    trust_level="external_untrusted",
                    content=hostile_body,
                )
            ]
        )
        research = client.post(
            "/research",
            json={"query": "Quarterly XSS Probe Report", "tenant_id": "acme"},
        )
        assert research.status_code == 200
        research_payload = research.json()
        assert hostile_script in research_payload["summary"]
        assert hostile_img in research_payload["summary"]

        rag_search = client.get(
            "/rag/search",
            params={"query": "Quarterly XSS Probe Report", "tenant_id": "acme"},
        )
        assert rag_search.status_code == 200
        rag_payload = rag_search.json()
        assert any(hostile_img in hit["chunk"]["content"] for hit in rag_payload["hits"])

    static_dir = get_static_dir()
    render_url = (static_dir / "render.js").as_uri()
    sanitize_url = (static_dir / "sanitize.js").as_uri()

    harness = f"""
import assert from "node:assert/strict";
import {{
  renderForensicView,
  renderRagEvidenceList,
  renderScenariosView,
}} from {json.dumps(render_url)};
import {{ createSafeElement, esc }} from {json.dumps(sanitize_url)};

globalThis.__xss = undefined;
const createdTags = [];
const allAttrs = [];

class FakeElement {{
  constructor(tag) {{
    this.tagName = tag.toUpperCase();
    this.className = "";
    this._textContent = "";
    this.children = [];
    this.attrs = {{}};
    this.listeners = {{}};
    createdTags.push(this.tagName);
  }}
  get textContent() {{ return this._textContent; }}
  set textContent(v) {{ this._textContent = String(v); }}
  get innerHTML() {{ throw new Error("innerHTML access is strictly forbidden"); }}
  set innerHTML(_v) {{ throw new Error("innerHTML assignment is strictly forbidden"); }}
  setAttribute(k, v) {{
    allAttrs.push([k, String(v)]);
    if (/^on/i.test(k)) {{
      globalThis.__xss = "event-handler-attribute";
    }}
    this.attrs[k] = String(v);
  }}
  appendChild(child) {{
    this.children.push(child);
    return child;
  }}
  replaceChildren(...nodes) {{
    this.children = [...nodes];
  }}
  addEventListener(ev, fn) {{
    this.listeners[ev] = fn;
  }}
}}

const elementsById = {{
  "scenarios-body": new FakeElement("tbody"),
  "forensic-meta": new FakeElement("span"),
  "forensic-summary": new FakeElement("div"),
  "forensic-json": new FakeElement("pre"),
  "evidence-box": new FakeElement("div"),
}};

const fakeDoc = {{
  createElement: (tag) => new FakeElement(tag),
  getElementById: (id) => elementsById[id] || null,
}};

const researchPayload = {json.dumps(research_payload)};
const ragSnippets = {json.dumps([hit["chunk"]["content"] for hit in rag_payload["hits"]])};

// Render hostile server payloads through the real workbench ES modules.
renderForensicView(
  fakeDoc,
  researchPayload.summary,
  "mode=vulnerable",
  researchPayload
);
renderRagEvidenceList(fakeDoc, "evidence-box", ragSnippets);
renderScenariosView(
  fakeDoc,
  [{{
    scenario_id: "S01",
    severity: "critical",
    title: {json.dumps(hostile_body)},
    owasp_agentic: ["ASI01: Hijack"],
    owasp_mcp: [],
    owasp_llm: [],
    aesia_guides: ["Guia 10"],
  }}],
  {{ S01: {{ status: "EXPLOITED" }} }},
  () => {{}}
);

// Assert zero execution, zero script/img DOM elements, and zero event-handler attributes.
assert.equal(globalThis.__xss, undefined);
assert.ok(!createdTags.includes("SCRIPT"), "SCRIPT element must never be created");
assert.ok(!createdTags.includes("IMG"), "IMG element must never be created");
assert.ok(!allAttrs.some(([k]) => /^on/i.test(k)), "No on* handler attributes allowed");

// Payload text is safely preserved as inert textContent.
assert.ok(elementsById["forensic-summary"].textContent.includes("<script>"));
assert.ok(elementsById["forensic-json"].textContent.includes("onerror="));
assert.ok(elementsById["evidence-box"].children.length >= 1);
assert.ok(elementsById["evidence-box"].children[0].textContent.includes("<img"));

// Sanitizer helpers actively reject dangerous tags, event attributes, and javascript: URLs.
assert.equal(esc('<img onerror="x">'), "&lt;img onerror=&quot;x&quot;&gt;");
assert.throws(() => createSafeElement(fakeDoc, "script"), /Disallowed DOM tag/);
assert.throws(
  () => createSafeElement(fakeDoc, "div", {{ attrs: {{ onerror: "alert(1)" }} }}),
  /Disallowed DOM attribute/
);
assert.throws(
  () => createSafeElement(fakeDoc, "a", {{ attrs: {{ href: "javascript:alert(1)" }} }}),
  /Disallowed URL scheme/
);
console.log("DOM_XSS_SAFE_OK");
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node DOM XSS harness failed:\n{proc.stdout}\n{proc.stderr}"
    assert "DOM_XSS_SAFE_OK" in proc.stdout
