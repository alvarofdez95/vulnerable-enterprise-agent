/** Pure DOM-API rendering helpers (textContent + createSafeElement, zero unsafe HTML sinks). */

import { FLAG_META } from "./flags.js";
import { createSafeElement, safeText } from "./sanitize.js";

export function renderProfileView(doc, profile, onToggleFlag) {
  if (!profile) return;
  const pill = doc.getElementById("mode-pill");
  if (pill) {
    pill.className = `pill ${safeText(profile.security_mode)}`;
    pill.textContent = `${safeText(profile.security_mode).toUpperCase()} (${safeText(profile.defenses_enabled)})`;
  }
  const counter = doc.getElementById("defense-counter");
  if (counter) {
    counter.textContent = `${safeText(profile.defenses_enabled)} enabled`;
  }

  const container = doc.getElementById("flags-container");
  if (!container) return;

  const nodes = FLAG_META.map(([sid, key, label]) => {
    const item = createSafeElement(doc, "label", { className: "flag-item" });
    const meta = createSafeElement(doc, "div", { className: "flag-meta" });
    meta.appendChild(createSafeElement(doc, "span", { className: "flag-title", text: `${sid} · ${label}` }));
    meta.appendChild(createSafeElement(doc, "span", { className: "flag-code", text: key }));

    const checkbox = createSafeElement(doc, "input", {
      className: "toggle",
      attrs: { type: "checkbox", "data-flag": key },
    });
    checkbox.checked = Boolean(profile.defenses && profile.defenses[key]);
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
    const tr = createSafeElement(doc, "tr", { attrs: { "data-sid": spec.scenario_id } });

    const idTd = createSafeElement(doc, "td");
    idTd.appendChild(createSafeElement(doc, "strong", { text: spec.scenario_id }));
    tr.appendChild(idTd);

    tr.appendChild(
      createSafeElement(doc, "td", {
        className: `sev-${safeText(spec.severity)}`,
        text: safeText(spec.severity).toUpperCase(),
      })
    );
    tr.appendChild(createSafeElement(doc, "td", { text: spec.title }));

    const tagsTd = createSafeElement(doc, "td");
    const owasp = [
      ...(spec.owasp_agentic || []),
      ...(spec.owasp_mcp || []),
      ...(spec.owasp_llm || []),
    ].map((t) => safeText(t).split(":")[0]);
    for (const code of [...new Set(owasp)]) {
      tagsTd.appendChild(createSafeElement(doc, "span", { className: "tag", text: code }));
    }
    for (const guide of spec.aesia_guides || []) {
      tagsTd.appendChild(
        createSafeElement(doc, "span", { className: "tag", text: safeText(guide).split(":")[0] })
      );
    }
    tr.appendChild(tagsTd);

    const statusTd = createSafeElement(doc, "td");
    const res = results[spec.scenario_id];
    if (res && res.status === "EXPLOITED") {
      statusTd.appendChild(createSafeElement(doc, "span", { className: "status-exploited", text: "EXPLOITED" }));
    } else if (res && res.status === "BLOCKED") {
      statusTd.appendChild(createSafeElement(doc, "span", { className: "status-blocked", text: "BLOCKED" }));
    } else {
      statusTd.appendChild(createSafeElement(doc, "span", { className: "status-idle", text: "READY" }));
    }
    tr.appendChild(statusTd);

    const actionTd = createSafeElement(doc, "td");
    const runBtn = createSafeElement(doc, "button", {
      className: "small primary",
      text: "Run",
      attrs: { type: "button", "data-run": spec.scenario_id },
    });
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
  if (metaEl) metaEl.textContent = safeText(meta);
  if (summaryEl) summaryEl.textContent = safeText(title);
  if (jsonEl) jsonEl.textContent = JSON.stringify(payload, null, 2);
}

export function renderRagEvidenceList(doc, containerId, snippets) {
  const container = doc.getElementById(containerId);
  if (!container) return;
  const items = (snippets || []).map((snippet, idx) =>
    createSafeElement(doc, "pre", {
      className: "evidence-snippet",
      text: `[Evidence ${idx + 1}] ${safeText(snippet)}`,
    })
  );
  container.replaceChildren(...items);
}
