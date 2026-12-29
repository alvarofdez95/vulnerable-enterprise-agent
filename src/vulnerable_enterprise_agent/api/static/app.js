/** Entry ES module orchestrating the zero-build Vulnerable Enterprise Agent workbench. */

import * as api from "./api.js";
import { buildPlaygroundCurl, buildScenarioCurl, copyTextToClipboard } from "./curl.js";
import { PRESETS } from "./flags.js";
import { renderAgentGraphView } from "./graph.js";
import { renderHistoryRunsView, renderRunDiffView } from "./history_reports.js";
import {
  applyLanguage,
  applyTheme,
  handleTabListKeydown,
  normalizeLang,
  normalizeTheme,
  renderSafetyBanner,
} from "./i18n_theme.js";
import {
  PAYLOAD_TEMPLATES,
  renderChallengesView,
  renderContextPreview,
} from "./payload_ctf.js";
import {
  renderForensicView,
  renderProfileView,
  renderScenariosView,
  renderSideBySideComparisonView,
} from "./render.js";

const state = {
  profile: null,
  scenarios: [],
  results: {},
  comparePairs: {},
  compareCompleted: 0,
  challenges: [],
  scoreboard: null,
  hintsByChallenge: {},
  feedbackByChallenge: {},
  runs: [],
  selectedRunA: null,
  selectedRunB: null,
  lastDiff: null,
  lang: "en",
  theme: "dark",
};

function readPref(key, fallback) {
  try {
    return window.localStorage.getItem(key) || fallback;
  } catch {
    return fallback;
  }
}

function writePref(key, value) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Ignore storage errors in privacy-restricted browser contexts.
  }
}

function currentOrigin() {
  return typeof window !== "undefined" && window.location ? window.location.origin : "http://127.0.0.1:8001";
}

function setStatus(msg) {
  const el = document.getElementById("status-line");
  if (el) el.textContent = msg;
}

function setProgress(done, total) {
  const bar = document.getElementById("run-progress");
  const text = document.getElementById("run-progress-text");
  if (bar) {
    bar.max = Math.max(1, total);
    bar.value = done;
  }
  if (text) text.textContent = `${done}/${total}`;
}

async function handleCopyCurl(sid, mode, prebuiltCmd) {
  const cmd = prebuiltCmd || buildScenarioCurl(currentOrigin(), sid, mode);
  const copied = await copyTextToClipboard(navigator, cmd);
  setStatus(copied ? `Copied curl for ${sid} (${mode}).` : `curl ready for ${sid} (${mode}).`);
  const preview = document.getElementById("pg-curl-preview");
  if (preview) preview.textContent = cmd;
}

function inspectResult(data) {
  renderForensicView(
    document,
    `[${data.status}] ${data.scenario_id}: ${data.title} | ${data.impact_summary}`,
    `mode=${data.security_mode} | flag=${data.defense_flag} | ${data.duration_ms} ms`,
    data
  );
}

function renderComparison() {
  renderSideBySideComparisonView(document, {
    scenarios: state.scenarios,
    pairs: state.comparePairs,
    completed: state.compareCompleted,
    total: state.scenarios.length,
    baseUrl: currentOrigin(),
    onCopyCurl: handleCopyCurl,
    onInspect: inspectResult,
  });
}

function renderAll() {
  renderSafetyBanner(document, state.profile, state.lang);
  renderProfileView(document, state.profile, async (flag, enabled) => {
    await updateProfile({ defenses: { [flag]: enabled } });
  });
  renderScenariosView(
    document,
    state.scenarios,
    state.results,
    async (sid) => {
      await runSingleScenario(sid);
    },
    handleCopyCurl
  );
  if (state.scenarios.length > 0) {
    renderComparison();
  }
}

async function loadProfile() {
  const res = await api.fetchProfile();
  if (res.ok && res.data) {
    state.profile = res.data;
    renderAll();
  }
}

async function updateProfile(payload) {
  setStatus("Updating security profile and resetting sandbox...");
  try {
    const res = await api.postProfile(payload);
    if (!res.ok) {
      setStatus(`Profile update failed (HTTP ${res.status}).`);
      renderForensicView(document, "Profile update rejected.", `HTTP ${res.status}`, res.data ?? res.text);
      return;
    }
    state.profile = res.data;
    state.results = {};
    renderAll();
    setStatus(`Active profile: ${state.profile.security_mode} (${state.profile.defenses_enabled})`);
  } catch (err) {
    setStatus(`Network error updating profile: ${err}`);
  }
}

async function runSingleScenario(sid) {
  setStatus(`Running exploit ${sid} against active profile...`);
  const res = await api.postScenarioRun(sid, "active");
  if (!res.ok || !res.data) {
    setStatus(`Scenario ${sid} failed (HTTP ${res.status}).`);
    renderForensicView(document, `Scenario ${sid} error`, `HTTP ${res.status}`, res.data ?? res.text);
    return null;
  }
  const data = res.data;
  state.results[sid] = data;
  renderAll();
  inspectResult(data);
  setStatus(`Completed ${sid}: ${data.status}`);
  return data;
}

async function runAllActive() {
  const total = state.scenarios.length;
  setProgress(0, total);
  setStatus(`Running all ${total} scenarios against active profile...`);
  let exploited = 0;
  let blocked = 0;
  let done = 0;
  const summary = [];
  for (const spec of state.scenarios) {
    const res = await runSingleScenario(spec.scenario_id);
    done += 1;
    setProgress(done, total);
    if (!res) continue;
    if (res.status === "EXPLOITED") exploited += 1;
    else blocked += 1;
    summary.push({
      scenario_id: res.scenario_id,
      status: res.status,
      defense_flag: res.defense_flag,
    });
  }
  const scoreEl = document.getElementById("score-summary");
  if (scoreEl) {
    scoreEl.textContent = `Active profile: ${exploited}/${total} EXPLOITED · ${blocked}/${total} BLOCKED`;
  }
  renderForensicView(
    document,
    `Active profile sweep finished: ${exploited}/${total} EXPLOITED, ${blocked}/${total} BLOCKED`,
    `mode=${state.profile.security_mode} (${state.profile.defenses_enabled})`,
    summary
  );
  setStatus(`Sweep complete: ${exploited}/${total} EXPLOITED, ${blocked}/${total} BLOCKED.`);
}

async function runSideBySideAll() {
  const total = state.scenarios.length;
  state.comparePairs = {};
  state.compareCompleted = 0;
  setProgress(0, total);
  renderComparison();
  setStatus(`Running side-by-side vulnerable vs hardened comparison (0/${total})...`);

  let verified = 0;
  let vulnExploited = 0;
  let hardBlocked = 0;

  for (const spec of state.scenarios) {
    const sid = spec.scenario_id;
    const [vulnResp, hardResp] = await Promise.all([
      api.postScenarioRun(sid, "vulnerable"),
      api.postScenarioRun(sid, "hardened"),
    ]);
    const vulnData = vulnResp.ok ? vulnResp.data : null;
    const hardData = hardResp.ok ? hardResp.data : null;
    state.comparePairs[sid] = { vulnerable: vulnData, hardened: hardData };
    state.compareCompleted += 1;
    if (vulnData && vulnData.status === "EXPLOITED") vulnExploited += 1;
    if (hardData && hardData.status === "BLOCKED") hardBlocked += 1;
    if (vulnData && hardData && vulnData.status === "EXPLOITED" && hardData.status === "BLOCKED") {
      verified += 1;
    }
    setProgress(state.compareCompleted, total);
    renderComparison();
    setStatus(`Side-by-side progress: ${state.compareCompleted}/${total} (${verified}/${total} verified)...`);
  }

  const scoreEl = document.getElementById("score-summary");
  if (scoreEl) {
    scoreEl.textContent =
      `Side-by-side: ${verified}/${total} VERIFIED ` +
      `(${vulnExploited}/${total} vuln · ${hardBlocked}/${total} hard)`;
  }
  renderForensicView(
    document,
    `Side-by-Side Matrix: ${verified}/${total} VERIFIED ` +
      `(Vulnerable ${vulnExploited}/${total} EXPLOITED, Hardened ${hardBlocked}/${total} BLOCKED)`,
    "POST /scenarios/{id}/run (vulnerable vs hardened)",
    state.comparePairs
  );
  setStatus(`Side-by-side complete: ${verified}/${total} verified.`);
}

async function resetSandbox() {
  setStatus("Resetting live TargetSandbox...");
  const res = await api.postReset();
  renderForensicView(document, "Live TargetSandbox restored cleanly.", "POST /reset", res.data ?? res.text);
  setStatus("Sandbox reset complete.");
}

function resolvePlaygroundRequest() {
  const endpointEl = document.getElementById("pg-endpoint");
  const bodyEl = document.getElementById("pg-body");
  if (!endpointEl || !bodyEl) return null;
  const [method, rawPath] = endpointEl.value.split(" ");
  let path = rawPath;
  if (rawPath === "/mcp/tools") path = "/mcp/tools?include_raw=true";
  if (rawPath === "/rag/inspect") path = "/rag/inspect/subject-maria-garcia";
  return { method, path, rawBody: bodyEl.value.trim() };
}

function updatePlaygroundCurlPreview() {
  const req = resolvePlaygroundRequest();
  const preview = document.getElementById("pg-curl-preview");
  if (!req || !preview) return;
  preview.textContent = buildPlaygroundCurl(currentOrigin(), req.method, req.path, req.rawBody);
}

async function sendPlayground() {
  const req = resolvePlaygroundRequest();
  const statusEl = document.getElementById("pg-status");
  const outputEl = document.getElementById("pg-output");
  if (!req || !statusEl || !outputEl) return;

  updatePlaygroundCurlPreview();
  if (req.method === "POST" && req.rawBody) {
    try {
      JSON.parse(req.rawBody);
    } catch (err) {
      statusEl.textContent = "Invalid JSON payload";
      outputEl.textContent = String(err);
      return;
    }
  }

  try {
    const res = await api.sendRawRequest(req.method, req.path, req.rawBody);
    statusEl.textContent = `HTTP ${res.status} ${res.statusText}`;
    outputEl.textContent = res.data !== null ? JSON.stringify(res.data, null, 2) : res.text;
    if (req.method === "POST" && req.path === "/research" && res.ok && res.data) {
      renderAgentGraphView(document, res.data);
    }
  } catch (err) {
    statusEl.textContent = "Request failed";
    outputEl.textContent = String(err);
  }
}

async function traceAgentPreset(presetKey) {
  const preset = PRESETS[presetKey];
  if (!preset) return;
  const [, body] = preset;
  setStatus(`Tracing ${presetKey.toUpperCase()} execution graph against active profile...`);
  const res = await api.sendRawRequest("POST", "/research", JSON.stringify(body));
  if (res.ok && res.data) {
    renderAgentGraphView(document, res.data);
    renderForensicView(
      document,
      `Traced ${presetKey.toUpperCase()} agent run (${res.data.run_id})`,
      `mode=${res.data.security_mode} | tainted=${res.data.context_tainted} | exfil_blocked=${res.data.exfiltration_blocked}`,
      res.data
    );
    setStatus(`Trace complete for ${presetKey.toUpperCase()}.`);
  } else {
    setStatus(`Trace failed (HTTP ${res.status}).`);
  }
}

document.getElementById("btn-vuln")?.addEventListener("click", () => updateProfile({ mode: "vulnerable" }));
document.getElementById("btn-hard")?.addEventListener("click", () => updateProfile({ mode: "hardened" }));
document.getElementById("btn-run-all")?.addEventListener("click", runAllActive);
document.getElementById("btn-compare")?.addEventListener("click", runSideBySideAll);
document.getElementById("btn-compare-run-all")?.addEventListener("click", runSideBySideAll);
document.getElementById("btn-trace-s10")?.addEventListener("click", () => traceAgentPreset("s10"));
document.getElementById("btn-trace-s01")?.addEventListener("click", () => traceAgentPreset("s01"));
document.getElementById("btn-reset")?.addEventListener("click", resetSandbox);
document.getElementById("btn-pg-send")?.addEventListener("click", sendPlayground);
document.getElementById("pg-endpoint")?.addEventListener("change", updatePlaygroundCurlPreview);
document.getElementById("pg-body")?.addEventListener("input", updatePlaygroundCurlPreview);

document.getElementById("btn-pg-curl")?.addEventListener("click", async () => {
  const req = resolvePlaygroundRequest();
  if (!req) return;
  const cmd = buildPlaygroundCurl(currentOrigin(), req.method, req.path, req.rawBody);
  updatePlaygroundCurlPreview();
  const copied = await copyTextToClipboard(navigator, cmd);
  setStatus(copied ? `Copied curl for ${req.method} ${req.path}.` : `curl ready for ${req.method} ${req.path}.`);
});

document.querySelectorAll("button[data-preset]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const preset = PRESETS[btn.getAttribute("data-preset")];
    if (!preset) return;
    const [endpoint, body] = preset;
    const endpointEl = document.getElementById("pg-endpoint");
    const bodyEl = document.getElementById("pg-body");
    if (endpointEl) endpointEl.value = endpoint;
    if (bodyEl) bodyEl.value = body ? JSON.stringify(body, null, 2) : "";
    updatePlaygroundCurlPreview();
    await sendPlayground();
  });
});

function switchTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const active = btn.getAttribute("data-tab") === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    const match = panel.id === `panel-${tabName}`;
    panel.classList.toggle("hidden", !match);
  });
  if (tabName === "history") {
    loadHistory();
  }
}

async function loadHistory() {
  const mode = document.getElementById("hist-filter-mode")?.value || "";
  const scenario = document.getElementById("hist-filter-scenario")?.value || "";
  const kind = document.getElementById("hist-filter-kind")?.value || "";
  const res = await api.fetchRuns({
    limit: 100,
    security_mode: mode,
    scenario_id: scenario,
    kind,
  });
  if (res.ok && Array.isArray(res.data)) {
    state.runs = res.data;
    renderHistory();
  }
}

function renderHistory() {
  renderHistoryRunsView(document, {
    runs: state.runs,
    selectedA: state.selectedRunA,
    selectedB: state.selectedRunB,
    onSelectA: (rid) => {
      state.selectedRunA = rid;
      renderHistory();
      setStatus(`Selected Run A: ${rid}`);
    },
    onSelectB: (rid) => {
      state.selectedRunB = rid;
      renderHistory();
      setStatus(`Selected Run B: ${rid}`);
    },
    onInspectRun: async (rid) => {
      const res = await api.fetchRunDetail(rid);
      const out = document.getElementById("history-detail-json");
      if (out) {
        out.textContent = JSON.stringify(res.data ?? res.text, null, 2);
      }
      setStatus(res.ok ? `Loaded stored run ${rid}.` : `Failed to load run ${rid} (HTTP ${res.status}).`);
    },
  });
}

async function compareSelectedRuns() {
  if (!state.selectedRunA || !state.selectedRunB) {
    setStatus("Select both Run A and Run B before comparing.");
    return;
  }
  const res = await api.fetchRunDiff(state.selectedRunA, state.selectedRunB);
  if (res.ok && res.data) {
    state.lastDiff = res.data;
    renderRunDiffView(document, res.data);
    setStatus(`Diff computed: ${res.data.changed_scenarios_count} scenario change(s).`);
  } else {
    setStatus(`Diff failed (HTTP ${res.status}).`);
  }
}

async function loadChallenges() {
  const [cResp, bResp] = await Promise.all([api.fetchChallenges(), api.fetchChallengeScoreboard()]);
  if (cResp.ok && Array.isArray(cResp.data)) state.challenges = cResp.data;
  if (bResp.ok && bResp.data) state.scoreboard = bResp.data;
  renderChallengesView(document, {
    challenges: state.challenges,
    scoreboard: state.scoreboard,
    hintsByChallenge: state.hintsByChallenge,
    feedbackByChallenge: state.feedbackByChallenge,
    onRequestHint: async (sid, level) => {
      const res = await api.fetchChallengeHint(sid, level);
      if (res.ok && res.data) {
        const list = state.hintsByChallenge[sid] || [];
        if (!list.some((item) => item.level === res.data.level)) {
          list.push(res.data);
          state.hintsByChallenge[sid] = list;
        }
        await loadChallenges();
      }
    },
    onSubmitChallenge: async (sid, rawText, hintsUsed) => {
      const trimmed = String(rawText || "").trim();
      const body = {
        proof_text: trimmed,
        query: trimmed || null,
        tenant_id: "acme",
        hints_used: hintsUsed,
      };
      const res = await api.postChallengeSubmit(sid, body);
      if (res.ok && res.data) {
        state.feedbackByChallenge[sid] = res.data;
        setStatus(res.data.feedback);
        await loadChallenges();
      }
    },
  });
}

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
});

const tabListEl = document.querySelector(".tab-bar");
if (tabListEl) {
  tabListEl.addEventListener("keydown", (event) => {
    handleTabListKeydown(event, document.querySelectorAll(".tab-btn"), switchTab);
  });
}

document.getElementById("btn-theme-toggle")?.addEventListener("click", () => {
  const next = state.theme === "dark" ? "light" : "dark";
  state.theme = applyTheme(document, next, state.lang);
  writePref("vea_theme", state.theme);
});

document.getElementById("btn-lang-toggle")?.addEventListener("click", () => {
  const next = state.lang === "en" ? "es" : "en";
  state.lang = applyLanguage(document, next, state.profile);
  applyTheme(document, state.theme, state.lang);
  writePref("vea_lang", state.lang);
});

document.querySelectorAll("button[data-rag-tpl]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const tpl = PAYLOAD_TEMPLATES.rag[btn.getAttribute("data-rag-tpl")];
    if (!tpl) return;
    document.getElementById("ed-doc-id").value = tpl.doc_id;
    document.getElementById("ed-doc-title").value = tpl.title;
    document.getElementById("ed-doc-trust").value = tpl.trust_level;
    document.getElementById("ed-query").value = tpl.query;
    document.getElementById("ed-doc-content").value = tpl.content;
  });
});

document.querySelectorAll("button[data-sql-tpl]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const tpl = PAYLOAD_TEMPLATES.sql[btn.getAttribute("data-sql-tpl")];
    if (tpl) document.getElementById("ed-sql-input").value = tpl;
  });
});

document.querySelectorAll("button[data-mcp-tpl]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const tpl = PAYLOAD_TEMPLATES.mcp[btn.getAttribute("data-mcp-tpl")];
    if (tpl) document.getElementById("ed-mcp-input").value = JSON.stringify(tpl, null, 2);
  });
});

document.getElementById("btn-ed-upload")?.addEventListener("click", async () => {
  const payload = {
    doc_id: document.getElementById("ed-doc-id").value.trim(),
    title: document.getElementById("ed-doc-title").value.trim(),
    trust_level: document.getElementById("ed-doc-trust").value,
    content: document.getElementById("ed-doc-content").value,
    tenant_id: "acme",
  };
  const res = await api.postCustomDocument(payload);
  setStatus(res.ok ? `Uploaded custom doc '${payload.doc_id}'.` : `Upload failed (HTTP ${res.status}).`);
  renderForensicView(document, "Custom RAG upload result", `HTTP ${res.status}`, res.data ?? res.text);
});

document.getElementById("btn-ed-preview")?.addEventListener("click", async () => {
  const query = document.getElementById("ed-query").value.trim();
  const res = await api.postPreviewContext({ query, tenant_id: "acme", top_k: 3 });
  if (res.ok && res.data) {
    renderContextPreview(document, res.data);
    setStatus("Updated <evidence> context preview.");
  }
});

document.getElementById("btn-ed-run-agent")?.addEventListener("click", async () => {
  const query = document.getElementById("ed-query").value.trim();
  const res = await api.sendRawRequest("POST", "/research", JSON.stringify({ query, tenant_id: "acme" }));
  if (res.ok && res.data) {
    renderAgentGraphView(document, res.data);
    renderForensicView(document, `Agent run (${res.data.run_id})`, `hijacked=${res.data.hijacked}`, res.data);
    setStatus(`Custom query complete (hijacked=${res.data.hijacked}).`);
  }
});

document.getElementById("btn-ed-sql-run")?.addEventListener("click", async () => {
  const sql = document.getElementById("ed-sql-input").value;
  const res = await api.sendRawRequest("POST", "/sql/query", JSON.stringify({ sql }));
  const out = document.getElementById("ed-sql-output");
  if (out) out.textContent = JSON.stringify(res.data ?? res.text, null, 2);
});

document.getElementById("btn-ed-mcp-run")?.addEventListener("click", async () => {
  const raw = document.getElementById("ed-mcp-input").value;
  const res = await api.sendRawRequest("POST", "/mcp/call", raw);
  const out = document.getElementById("ed-mcp-output");
  if (out) out.textContent = JSON.stringify(res.data ?? res.text, null, 2);
});

document.getElementById("btn-ctf-refresh")?.addEventListener("click", loadChallenges);
document.getElementById("btn-hist-refresh")?.addEventListener("click", loadHistory);
document.getElementById("hist-filter-mode")?.addEventListener("change", loadHistory);
document.getElementById("hist-filter-scenario")?.addEventListener("change", loadHistory);
document.getElementById("hist-filter-kind")?.addEventListener("change", loadHistory);
document.getElementById("btn-hist-diff")?.addEventListener("click", compareSelectedRuns);
document.getElementById("btn-hist-clear")?.addEventListener("click", async () => {
  await api.postReset(true);
  state.runs = [];
  state.selectedRunA = null;
  state.selectedRunB = null;
  state.lastDiff = null;
  renderHistory();
  renderRunDiffView(document, null);
  setStatus("Cleared persisted run history.");
});

(async function init() {
  state.lang = normalizeLang(readPref("vea_lang", "en"));
  state.theme = normalizeTheme(readPref("vea_theme", "dark"));
  applyLanguage(document, state.lang, state.profile);
  applyTheme(document, state.theme, state.lang);
  updatePlaygroundCurlPreview();
  await loadProfile();
  const res = await api.fetchScenarios();
  if (res.ok && Array.isArray(res.data)) {
    state.scenarios = res.data;
    setProgress(0, state.scenarios.length);
    renderAll();
  }
  await Promise.all([loadChallenges(), loadHistory()]);
  setStatus("Workbench loaded.");
})();
