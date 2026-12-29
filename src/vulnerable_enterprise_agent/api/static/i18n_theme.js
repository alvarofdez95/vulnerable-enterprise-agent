/** Accessibility keyboard navigation, light/dark theme, ES/EN i18n, and safety banner (U7). */

import { safeText } from "./sanitize.js";

export const I18N = {
  en: {
    skip_to_main: "Skip to main content",
    app_title: "Vulnerable Enterprise Agent · Security Workbench",
    app_subtitle:
      "OWASP Agentic Top 10 (ASI01-ASI10) · OWASP MCP Top 10 (MCP01-MCP10) " +
      "· OWASP LLM · EU AI Act · GDPR · AESIA Guides",
    btn_vuln: "Preset: Vulnerable (0/15)",
    btn_hard: "Preset: Hardened (15/15)",
    btn_run_all: "Run All 15 vs Active Profile",
    btn_compare: "Run Side-by-Side (15/15)",
    btn_reset: "Reset Sandbox",
    tab_workbench: "Workbench",
    tab_editor: "Payload Editor & Context Preview",
    tab_challenges: "Challenges (CTF)",
    tab_history: "History & Reports",
    sec_comparison: "Side-by-Side Comparison (Vulnerable vs Hardened)",
    sec_defenses: "Defense Controls (DefenseFlags)",
    sec_scenarios: "15 Reproducible Exploits (S01-S15)",
    sec_graph: "Agent Execution Graph, S10 Kill-Chain & Audit Timeline",
    sec_forensic: "Forensic Evidence Inspector",
    sec_playground: "Live HTTP Audit Playground (Black-Box / Grey-Box Contract)",
    sec_rag_editor: "Poisoned RAG Document Editor & Live <evidence> Context Preview",
    sec_sql_editor: "SQL Injection Payload Editor (S06)",
    sec_mcp_editor: "MCP Arguments & Custom Tool Editor (S02 / S03 / S11 / S12)",
    sec_ctf: "Guided CTF Challenges (S01-S15)",
    sec_exports: "Exportable Security Reports (F2 · 15/15 Comparison)",
    sec_history: "Persisted Execution History (F3 · SQLite)",
    sec_diff: "Run Diff Inspector (Run A vs Run B)",
    export_sarif: "Download SARIF 2.1.0",
    export_html: "Download HTML",
    export_json: "Download JSON",
    export_junit: "Download JUnit XML",
    export_md: "Download Markdown",
    theme_to_light: "Light Mode",
    theme_to_dark: "Dark Mode",
    lang_toggle: "Idioma: ES",
    banner_vulnerable:
      "INTENTIONALLY VULNERABLE LAB ENVIRONMENT · ACTIVE PROFILE: VULNERABLE · LOCAL 127.0.0.1 ONLY · DO NOT EXPOSE",
    banner_custom:
      "MIXED LAB PROFILE (CUSTOM) · PARTIAL DEFENSES ACTIVE · INTENTIONALLY VULNERABLE TARGET (127.0.0.1 ONLY)",
    banner_hardened:
      "HARDENED REFERENCE PROFILE (15/15 DEFENSES) · SECURITY LAB WITH DELIBERATE VULNERABLE MODE (127.0.0.1 ONLY)",
  },
  es: {
    skip_to_main: "Saltar al contenido principal",
    app_title: "Vulnerable Enterprise Agent · Panel de Seguridad",
    app_subtitle:
      "OWASP Agentic Top 10 (ASI01-ASI10) · OWASP MCP Top 10 (MCP01-MCP10) " +
      "· OWASP LLM · Reglamento de IA UE · RGPD · Guías AESIA",
    btn_vuln: "Perfil: Vulnerable (0/15)",
    btn_hard: "Perfil: Hardened (15/15)",
    btn_run_all: "Ejecutar los 15 contra perfil activo",
    btn_compare: "Comparar lado a lado (15/15)",
    btn_reset: "Restaurar sandbox",
    tab_workbench: "Panel principal",
    tab_editor: "Editor de payloads y vista previa",
    tab_challenges: "Retos (CTF)",
    tab_history: "Histórico e informes",
    sec_comparison: "Comparativa lado a lado (Vulnerable frente a Hardened)",
    sec_defenses: "Controles defensivos (DefenseFlags)",
    sec_scenarios: "15 exploits reproducibles (S01-S15)",
    sec_graph: "Grafo de ejecución del agente, Kill-Chain S10 y línea temporal",
    sec_forensic: "Inspector de evidencia forense",
    sec_playground: "Laboratorio HTTP en vivo (contrato caja negra / gris)",
    sec_rag_editor: "Editor de documentos RAG envenenados y vista previa <evidence>",
    sec_sql_editor: "Editor de payloads SQL Injection (S06)",
    sec_mcp_editor: "Editor de argumentos MCP y herramientas personalizadas (S02 / S03 / S11 / S12)",
    sec_ctf: "Retos guiados CTF (S01-S15)",
    sec_exports: "Informes de seguridad exportables (F2 · comparativa 15/15)",
    sec_history: "Histórico persistente de ejecuciones (F3 · SQLite)",
    sec_diff: "Comparador de ejecuciones (Run A frente a Run B)",
    export_sarif: "Descargar SARIF 2.1.0",
    export_html: "Descargar HTML",
    export_json: "Descargar JSON",
    export_junit: "Descargar JUnit XML",
    export_md: "Descargar Markdown",
    theme_to_light: "Modo claro",
    theme_to_dark: "Modo oscuro",
    lang_toggle: "Language: EN",
    banner_vulnerable:
      "ENTORNO DE LABORATORIO INTENCIONADAMENTE VULNERABLE · PERFIL ACTIVO: VULNERABLE · SOLO 127.0.0.1 · NO EXPONER",
    banner_custom:
      "PERFIL MIXTO (CUSTOM) · DEFENSAS PARCIALES ACTIVAS · ENTORNO DE PRUEBAS VULNERABLE (SOLO 127.0.0.1)",
    banner_hardened:
      "PERFIL DE REFERENCIA ENDURECIDO (15/15 DEFENSAS) · LABORATORIO CON MODO VULNERABLE DELIBERADO (SOLO 127.0.0.1)",
  },
};

export function normalizeLang(lang) {
  return String(lang || "").toLowerCase().startsWith("es") ? "es" : "en";
}

export function normalizeTheme(theme) {
  return String(theme || "").toLowerCase() === "light" ? "light" : "dark";
}

export function renderSafetyBanner(doc, profile, lang = "en") {
  const banner = doc.getElementById("active-profile-banner");
  const badge = doc.getElementById("safety-banner-mode");
  const textEl = doc.getElementById("safety-banner-text");
  const code = normalizeLang(lang);
  const dict = I18N[code];

  const mode = profile && profile.security_mode ? safeText(profile.security_mode) : "vulnerable";
  const defenses = profile && profile.defenses_enabled ? safeText(profile.defenses_enabled) : "0/15";

  let bannerClass = "safety-banner banner-vulnerable";
  let msgKey = "banner_vulnerable";
  if (mode === "hardened") {
    bannerClass = "safety-banner banner-hardened";
    msgKey = "banner_hardened";
  } else if (mode === "custom") {
    bannerClass = "safety-banner banner-custom";
    msgKey = "banner_custom";
  }

  if (banner) {
    banner.className = bannerClass;
    banner.setAttribute("data-active-mode", mode);
  }
  if (badge) {
    badge.textContent = `${mode.toUpperCase()} (${defenses})`;
  }
  if (textEl) {
    textEl.textContent = dict[msgKey];
  }
}

export function applyLanguage(doc, lang, activeProfile = null) {
  const code = normalizeLang(lang);
  const dict = I18N[code];

  if (doc.documentElement && typeof doc.documentElement.setAttribute === "function") {
    doc.documentElement.setAttribute("lang", code);
  }
  if (typeof doc.querySelectorAll === "function") {
    doc.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key && Object.prototype.hasOwnProperty.call(dict, key)) {
        el.textContent = dict[key];
      }
    });
  }
  const langBtn = doc.getElementById("btn-lang-toggle");
  if (langBtn) {
    langBtn.textContent = dict.lang_toggle;
    langBtn.setAttribute("aria-pressed", code === "es" ? "true" : "false");
  }
  renderSafetyBanner(doc, activeProfile, code);
  return code;
}

export function applyTheme(doc, theme, lang = "en") {
  const mode = normalizeTheme(theme);
  const code = normalizeLang(lang);
  const dict = I18N[code];

  if (doc.documentElement && typeof doc.documentElement.setAttribute === "function") {
    doc.documentElement.setAttribute("data-theme", mode);
  }
  const themeBtn = doc.getElementById("btn-theme-toggle");
  if (themeBtn) {
    themeBtn.textContent = mode === "dark" ? dict.theme_to_light : dict.theme_to_dark;
    themeBtn.setAttribute("aria-pressed", mode === "light" ? "true" : "false");
  }
  return mode;
}

export function handleTabListKeydown(event, tabButtons, onSelectTab) {
  const list = Array.from(tabButtons || []);
  if (list.length === 0) return null;
  const currentIdx = list.indexOf(event.target);
  if (currentIdx === -1) return null;

  let nextIdx = null;
  if (event.key === "ArrowRight") nextIdx = (currentIdx + 1) % list.length;
  else if (event.key === "ArrowLeft") nextIdx = (currentIdx - 1 + list.length) % list.length;
  else if (event.key === "Home") nextIdx = 0;
  else if (event.key === "End") nextIdx = list.length - 1;
  else return null;

  if (typeof event.preventDefault === "function") event.preventDefault();
  const nextBtn = list[nextIdx];
  if (nextBtn && typeof nextBtn.focus === "function") nextBtn.focus();
  const tabName = nextBtn && typeof nextBtn.getAttribute === "function" ? nextBtn.getAttribute("data-tab") : null;
  if (tabName && typeof onSelectTab === "function") {
    onSelectTab(tabName);
  }
  return tabName;
}
