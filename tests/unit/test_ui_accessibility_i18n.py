"""Unit tests for U7 accessibility, light/dark theme, ES/EN i18n, and permanent safety banner."""

import json
import shutil
import subprocess

from fastapi.testclient import TestClient

from vulnerable_enterprise_agent.api import create_app
from vulnerable_enterprise_agent.api.dashboard import get_static_dir
from vulnerable_enterprise_agent.config import Settings


def test_accessibility_markup_themes_and_i18n_in_node() -> None:
    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required to test U7 i18n_theme ES module"

    app = create_app(settings=Settings(security_mode="vulnerable"))
    with TestClient(app) as client:
        html = client.get("/").text
        css = client.get("/static/styles.css").text
        assert client.get("/static/i18n_theme.js").status_code == 200

    # Accessibility landmarks, permanent banner, ARIA live regions, and toggles.
    assert 'class="skip-link"' in html
    assert 'id="main-content"' in html
    assert 'id="active-profile-banner"' in html
    assert 'role="alert"' in html
    assert 'id="btn-theme-toggle"' in html
    assert 'id="btn-lang-toggle"' in html
    assert 'aria-controls="panel-workbench"' in html
    assert 'aria-labelledby="tab-history"' in html
    assert 'aria-live="polite"' in html

    # Theme tokens, visible focus ring, responsive breakpoint, and safety banner styles.
    assert ':root[data-theme="light"]' in css
    assert ":focus-visible" in css
    assert ".skip-link" in css
    assert ".safety-banner.banner-vulnerable" in css
    assert "@media (max-width: 720px)" in css

    mod_url = (get_static_dir() / "i18n_theme.js").as_uri()
    harness = f"""
import assert from "node:assert/strict";
import {{
  I18N,
  applyLanguage,
  applyTheme,
  handleTabListKeydown,
  renderSafetyBanner,
}} from {json.dumps(mod_url)};

assert.ok(I18N.en.banner_vulnerable.includes("VULNERABLE"));
assert.ok(I18N.es.banner_vulnerable.includes("VULNERABLE"));

class FakeEl {{
  constructor(tag, attrs = {{}}) {{
    this.tagName = tag.toUpperCase();
    this.className = "";
    this.textContent = "";
    this.attrs = {{ ...attrs }};
    this.focused = false;
  }}
  getAttribute(k) {{ return this.attrs[k] ?? null; }}
  setAttribute(k, v) {{ this.attrs[k] = String(v); }}
  focus() {{ this.focused = true; }}
}}

const docRoot = new FakeEl("html");
const i18nNodes = [
  new FakeEl("h1", {{ "data-i18n": "app_title" }}),
  new FakeEl("button", {{ "data-i18n": "btn_hard" }}),
  new FakeEl("a", {{ "data-i18n": "export_sarif" }}),
];
const els = {{
  "active-profile-banner": new FakeEl("div"),
  "safety-banner-mode": new FakeEl("span"),
  "safety-banner-text": new FakeEl("span"),
  "btn-theme-toggle": new FakeEl("button"),
  "btn-lang-toggle": new FakeEl("button"),
}};
const doc = {{
  documentElement: docRoot,
  getElementById: (id) => els[id] || null,
  querySelectorAll: (sel) => (sel === "[data-i18n]" ? i18nNodes : []),
}};

// Switch language to Spanish and verify document lang, labels, and banner text.
const vulnProfile = {{ security_mode: "vulnerable", defenses_enabled: "0/15" }};
assert.equal(applyLanguage(doc, "es", vulnProfile), "es");
assert.equal(docRoot.getAttribute("lang"), "es");
assert.ok(i18nNodes[0].textContent.includes("Panel de Seguridad"));
assert.equal(i18nNodes[2].textContent, "Descargar SARIF 2.1.0");
assert.ok(els["active-profile-banner"].className.includes("banner-vulnerable"));
assert.ok(els["safety-banner-text"].textContent.includes("INTENCIONADAMENTE VULNERABLE"));

// Switch active profile banner to hardened and custom modes.
renderSafetyBanner(doc, {{ security_mode: "hardened", defenses_enabled: "15/15" }}, "en");
assert.ok(els["active-profile-banner"].className.includes("banner-hardened"));
assert.equal(els["safety-banner-mode"].textContent, "HARDENED (15/15)");

renderSafetyBanner(doc, {{ security_mode: "custom", defenses_enabled: "7/15" }}, "en");
assert.ok(els["active-profile-banner"].className.includes("banner-custom"));
assert.equal(els["safety-banner-mode"].textContent, "CUSTOM (7/15)");

// Toggle dark <-> light theme.
assert.equal(applyTheme(doc, "light", "es"), "light");
assert.equal(docRoot.getAttribute("data-theme"), "light");
assert.equal(els["btn-theme-toggle"].textContent, "Modo oscuro");
assert.equal(els["btn-theme-toggle"].getAttribute("aria-pressed"), "true");

assert.equal(applyTheme(doc, "dark", "en"), "dark");
assert.equal(docRoot.getAttribute("data-theme"), "dark");
assert.equal(els["btn-theme-toggle"].textContent, "Light Mode");

// Keyboard navigation across tabs (ArrowRight, ArrowLeft, Home, End).
const tabs = [
  new FakeEl("button", {{ "data-tab": "workbench" }}),
  new FakeEl("button", {{ "data-tab": "editor" }}),
  new FakeEl("button", {{ "data-tab": "challenges" }}),
  new FakeEl("button", {{ "data-tab": "history" }}),
];
const selected = [];
let prevented = 0;
const makeEvent = (key, target) => ({{
  key,
  target,
  preventDefault: () => {{ prevented += 1; }},
}});
const pick = (t) => selected.push(t);

assert.equal(handleTabListKeydown(makeEvent("ArrowRight", tabs[0]), tabs, pick), "editor");
assert.equal(handleTabListKeydown(makeEvent("End", tabs[1]), tabs, pick), "history");
assert.equal(handleTabListKeydown(makeEvent("ArrowLeft", tabs[3]), tabs, pick), "challenges");
assert.equal(handleTabListKeydown(makeEvent("Home", tabs[2]), tabs, pick), "workbench");
assert.deepEqual(selected, ["editor", "history", "challenges", "workbench"]);
assert.equal(prevented, 4);
assert.equal(tabs[0].focused, true);
console.log("U7_A11Y_THEME_I18N_OK");
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Node U7 test failed:\n{proc.stdout}\n{proc.stderr}"
    assert "U7_A11Y_THEME_I18N_OK" in proc.stdout
