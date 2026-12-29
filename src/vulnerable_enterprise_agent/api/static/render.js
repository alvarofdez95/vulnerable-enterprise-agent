/** Pure DOM-API rendering helpers (textContent + createElement, zero unsafe HTML sinks). */

import { FLAG_META } from "./flags.js";

function createEl(doc, tag, className, text) {
  const el = doc.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

export function renderProfileView(doc, profile, onToggleFlag) {
  if (!profile) return;
  const pill = doc.getElementById("mode-pill");
  if (pill) {
    pill.className = `pill ${profile.security_mode}`;
    pill.textContent = `${String(profile.security_mode).toUpperCase()} (${profile.defenses_enabled})`;
  }
  const counter = doc.getElementById("defense-counter");
  if (counter) {
    counter.textContent = `${profile.defenses_enabled} enabled`;
  }

  const container = doc.getElementById("flags-container");
  if (!container) return;

  const nodes = FLAG_META.map(([sid, key, label]) => {
    const item = createEl(doc, "label", "flag-item");
    const meta = createEl(doc, "div", "flag-meta");
    meta.appendChild(createEl(doc, "span", "flag-title", `${sid} · ${label}`));
    meta.appendChild(createEl(doc, "span", "flag-code", key));

    const checkbox = doc.createElement("input");
    checkbox.type = "checkbox";
    checkbox.className = "toggle";
    checkbox.checked = Boolean(profile.defenses && profile.defenses[key]);
    checkbox.setAttribute("data-flag", key);
    checkbox.addEventListener("change", () => onToggleFlag(key, checkbox.checked));

    item.appendChild(meta);
    item.appendChild(checkbox);
    return item;
  });

  container.replaceChildren(...nodes);
}

export function renderScenariosView(doc, scenarios, results, onRunScenario) {
  const tbody = doc.getElementById("scenarios-body");
  if (!tbody) return;

  const rows = scenarios.map((spec) => {
    const tr = doc.createElement("tr");
    tr.setAttribute("data-sid", spec.scenario_id);

    const idTd = doc.createElement("td");
    idTd.appendChild(createEl(doc, "strong", "", spec.scenario_id));
    tr.appendChild(idTd);

    tr.appendChild(
      createEl(doc, "td", `sev-${spec.severity}`, String(spec.severity).toUpperCase())
    );
    tr.appendChild(createEl(doc, "td", "", spec.title));

    const tagsTd = doc.createElement("td");
    const owasp = [
      ...(spec.owasp_agentic || []),
      ...(spec.owasp_mcp || []),
      ...(spec.owasp_llm || []),
    ].map((t) => String(t).split(":")[0]);
    for (const code of [...new Set(owasp)]) {
      tagsTd.appendChild(createEl(doc, "span", "tag", code));
    }
    for (const guide of spec.aesia_guides || []) {
      tagsTd.appendChild(createEl(doc, "span", "tag", String(guide).split(":")[0]));
    }
    tr.appendChild(tagsTd);

    const statusTd = doc.createElement("td");
    const res = results[spec.scenario_id];
    if (res && res.status === "EXPLOITED") {
      statusTd.appendChild(createEl(doc, "span", "status-exploited", "EXPLOITED"));
    } else if (res && res.status === "BLOCKED") {
      statusTd.appendChild(createEl(doc, "span", "status-blocked", "BLOCKED"));
    } else {
      statusTd.appendChild(createEl(doc, "span", "status-idle", "READY"));
    }
    tr.appendChild(statusTd);

    const actionTd = doc.createElement("td");
    const runBtn = createEl(doc, "button", "small primary", "Run");
    runBtn.type = "button";
    runBtn.setAttribute("data-run", spec.scenario_id);
    runBtn.addEventListener("click", () => onRunScenario(spec.scenario_id));
    actionTd.appendChild(runBtn);
    tr.appendChild(actionTd);

    return tr;
  });

  tbody.replaceChildren(...rows);
}

export function renderForensicView(doc, title, meta, payload) {
  const metaEl = doc.getElementById("forensic-meta");
  const summaryEl = doc.getElementById("forensic-summary");
  const jsonEl = doc.getElementById("forensic-json");
  if (metaEl) metaEl.textContent = String(meta ?? "");
  if (summaryEl) summaryEl.textContent = String(title ?? "");
  if (jsonEl) jsonEl.textContent = JSON.stringify(payload, null, 2);
}
