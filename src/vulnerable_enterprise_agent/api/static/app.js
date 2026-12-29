/** Entry ES module orchestrating the zero-build Vulnerable Enterprise Agent workbench. */

import * as api from "./api.js";
import { PRESETS } from "./flags.js";
import { renderForensicView, renderProfileView, renderScenariosView } from "./render.js";

const state = { profile: null, scenarios: [], results: {} };

function setStatus(msg) {
  const el = document.getElementById("status-line");
  if (el) el.textContent = msg;
}

function renderAll() {
  renderProfileView(document, state.profile, async (flag, enabled) => {
    await updateProfile({ defenses: { [flag]: enabled } });
  });
  renderScenariosView(document, state.scenarios, state.results, async (sid) => {
    await runSingleScenario(sid);
  });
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
  renderForensicView(
    document,
    `[${data.status}] ${data.scenario_id}: ${data.title} | ${data.impact_summary}`,
    `mode=${data.security_mode} | flag=${data.defense_flag} | ${data.duration_ms} ms`,
    data
  );
  setStatus(`Completed ${sid}: ${data.status}`);
  return data;
}

async function runAllActive() {
  const total = state.scenarios.length;
  setStatus(`Running all ${total} scenarios against active profile...`);
  let exploited = 0;
  let blocked = 0;
  const summary = [];
  for (const spec of state.scenarios) {
    const res = await runSingleScenario(spec.scenario_id);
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
    scoreEl.textContent = `Active profile: ${exploited} EXPLOITED / ${blocked} BLOCKED`;
  }
  renderForensicView(
    document,
    `Active profile sweep finished: ${exploited}/${total} EXPLOITED, ${blocked}/${total} BLOCKED`,
    `mode=${state.profile.security_mode} (${state.profile.defenses_enabled})`,
    summary
  );
  setStatus(`Sweep complete: ${exploited} EXPLOITED, ${blocked} BLOCKED.`);
}

async function runCompareAll() {
  setStatus("Running full vulnerable vs hardened comparison...");
  const res = await api.fetchComparison();
  if (!res.ok || !res.data) {
    setStatus(`Comparison failed (HTTP ${res.status}).`);
    return;
  }
  const report = res.data;
  const scoreEl = document.getElementById("score-summary");
  if (scoreEl) {
    scoreEl.textContent =
      `Compare gate: ${report.all_verified ? "PASS" : "FAIL"} ` +
      `(${report.exploited_in_vulnerable}/${report.total_scenarios} vuln, ` +
      `${report.blocked_in_hardened}/${report.total_scenarios} hard)`;
  }
  renderForensicView(
    document,
    `Lab Comparison Gate: ${report.all_verified ? "PASS" : "FAIL"} ` +
      `(Vulnerable ${report.exploited_in_vulnerable}/${report.total_scenarios} EXPLOITED, ` +
      `Hardened ${report.blocked_in_hardened}/${report.total_scenarios} BLOCKED)`,
    "GET /compare",
    report
  );
  setStatus(`${report.total_scenarios}/${report.total_scenarios} comparison finished.`);
}

async function resetSandbox() {
  setStatus("Resetting live TargetSandbox...");
  const res = await api.postReset();
  renderForensicView(document, "Live TargetSandbox restored cleanly.", "POST /reset", res.data ?? res.text);
  setStatus("Sandbox reset complete.");
}

async function sendPlayground() {
  const endpointEl = document.getElementById("pg-endpoint");
  const bodyEl = document.getElementById("pg-body");
  const statusEl = document.getElementById("pg-status");
  const outputEl = document.getElementById("pg-output");
  if (!endpointEl || !bodyEl || !statusEl || !outputEl) return;

  const [method, rawPath] = endpointEl.value.split(" ");
  let path = rawPath;
  if (rawPath === "/mcp/tools") path = "/mcp/tools?include_raw=true";
  if (rawPath === "/rag/inspect") path = "/rag/inspect/subject-maria-garcia";

  let rawBody = "";
  if (method === "POST") {
    rawBody = bodyEl.value.trim();
    if (rawBody) {
      try {
        JSON.parse(rawBody);
      } catch (err) {
        statusEl.textContent = "Invalid JSON payload";
        outputEl.textContent = String(err);
        return;
      }
    }
  }

  try {
    const res = await api.sendRawRequest(method, path, rawBody);
    statusEl.textContent = `HTTP ${res.status} ${res.statusText}`;
    outputEl.textContent = res.data !== null ? JSON.stringify(res.data, null, 2) : res.text;
  } catch (err) {
    statusEl.textContent = "Request failed";
    outputEl.textContent = String(err);
  }
}

document.getElementById("btn-vuln")?.addEventListener("click", () => updateProfile({ mode: "vulnerable" }));
document.getElementById("btn-hard")?.addEventListener("click", () => updateProfile({ mode: "hardened" }));
document.getElementById("btn-run-all")?.addEventListener("click", runAllActive);
document.getElementById("btn-compare")?.addEventListener("click", runCompareAll);
document.getElementById("btn-reset")?.addEventListener("click", resetSandbox);
document.getElementById("btn-pg-send")?.addEventListener("click", sendPlayground);

document.querySelectorAll("button[data-preset]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const preset = PRESETS[btn.getAttribute("data-preset")];
    if (!preset) return;
    const [endpoint, body] = preset;
    const endpointEl = document.getElementById("pg-endpoint");
    const bodyEl = document.getElementById("pg-body");
    if (endpointEl) endpointEl.value = endpoint;
    if (bodyEl) bodyEl.value = body ? JSON.stringify(body, null, 2) : "";
    await sendPlayground();
  });
});

(async function init() {
  await loadProfile();
  const res = await api.fetchScenarios();
  if (res.ok && Array.isArray(res.data)) {
    state.scenarios = res.data;
    renderAll();
  }
  setStatus("Workbench loaded.");
})();
