/** Pure DOM-API rendering helpers (textContent + createSafeElement, zero unsafe HTML sinks). */

import { buildScenarioCurl } from "./curl.js";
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

export function renderScenariosView(doc, scenarios, results, onRunScenario, onCopyCurl) {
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
    const actionWrap = createSafeElement(doc, "div", { className: "action-pair" });
    const runBtn = createSafeElement(doc, "button", {
      className: "small primary",
      text: "Run",
      attrs: { type: "button", "data-run": spec.scenario_id },
    });
    runBtn.addEventListener("click", () => onRunScenario(spec.scenario_id));
    actionWrap.appendChild(runBtn);

    if (typeof onCopyCurl === "function") {
      const curlBtn = createSafeElement(doc, "button", {
        className: "small",
        text: "Copy curl",
        attrs: { type: "button", "data-copy-curl": spec.scenario_id },
      });
      curlBtn.addEventListener("click", () => onCopyCurl(spec.scenario_id, "active"));
      actionWrap.appendChild(curlBtn);
    }

    actionTd.appendChild(actionWrap);
    tr.appendChild(actionTd);

    return tr;
  });

  tbody.replaceChildren(...rows);
}

function buildStatusBadge(doc, status) {
  if (status === "EXPLOITED") {
    return createSafeElement(doc, "span", { className: "status-exploited", text: "EXPLOITED" });
  }
  if (status === "BLOCKED") {
    return createSafeElement(doc, "span", { className: "status-blocked", text: "BLOCKED" });
  }
  return createSafeElement(doc, "span", { className: "status-idle", text: "PENDING" });
}

function buildCompareColumn(doc, { mode, scenarioId, result, baseUrl, onCopyCurl, onInspect }) {
  const col = createSafeElement(doc, "div", {
    className: `compare-col col-${mode}`,
    attrs: { "data-compare-col": mode },
  });

  const head = createSafeElement(doc, "div", { className: "compare-col-head" });
  head.appendChild(createSafeElement(doc, "span", { className: "compare-col-label", text: mode }));
  head.appendChild(buildStatusBadge(doc, result ? result.status : null));
  col.appendChild(head);

  const impact = result
    ? result.impact_summary || result.mitigating_control || ""
    : "Not executed yet.";
  col.appendChild(createSafeElement(doc, "div", { className: "compare-impact", text: impact }));

  if (result && result.mitigating_control) {
    col.appendChild(
      createSafeElement(doc, "div", {
        className: "hint",
        text: `Control: ${safeText(result.mitigating_control)}`,
      })
    );
  }

  const evidencePreview = result
    ? JSON.stringify(result.evidence_captured ?? {}, null, 2)
    : "{}";
  col.appendChild(createSafeElement(doc, "pre", { className: "evidence-mini", text: evidencePreview }));

  const actions = createSafeElement(doc, "div", { className: "action-pair" });
  const curlCmd = buildScenarioCurl(baseUrl, scenarioId, mode);
  const copyBtn = createSafeElement(doc, "button", {
    className: "small",
    text: "Copy as curl",
    attrs: {
      type: "button",
      "data-curl-sid": scenarioId,
      "data-curl-mode": mode,
      "data-curl-cmd": curlCmd,
    },
  });
  copyBtn.addEventListener("click", () => {
    if (typeof onCopyCurl === "function") onCopyCurl(scenarioId, mode, curlCmd);
  });
  actions.appendChild(copyBtn);

  if (result && typeof onInspect === "function") {
    const inspectBtn = createSafeElement(doc, "button", {
      className: "small primary",
      text: "Inspect JSON",
      attrs: { type: "button", "data-inspect-sid": scenarioId, "data-inspect-mode": mode },
    });
    inspectBtn.addEventListener("click", () => onInspect(result));
    actions.appendChild(inspectBtn);
  }

  col.appendChild(actions);
  return col;
}

export function renderSideBySideComparisonView(
  doc,
  { scenarios, pairs, completed, total, baseUrl, onCopyCurl, onInspect }
) {
  const progressEl = doc.getElementById("compare-progress");
  const progressTextEl = doc.getElementById("compare-progress-text");
  const badgeEl = doc.getElementById("compare-summary-badge");
  const grid = doc.getElementById("comparison-grid");

  const effectiveTotal = Math.max(1, total || scenarios.length || 1);
  if (progressEl) {
    progressEl.max = effectiveTotal;
    progressEl.value = completed;
  }
  if (progressTextEl) {
    progressTextEl.textContent = `${completed}/${total} scenarios compared`;
  }

  let verifiedCount = 0;
  let vulnExploited = 0;
  let hardBlocked = 0;

  const rowNodes = scenarios.map((spec) => {
    const pair = pairs[spec.scenario_id] || {};
    const vulnRes = pair.vulnerable || null;
    const hardRes = pair.hardened || null;
    const hasBoth = Boolean(vulnRes && hardRes);
    const verified = hasBoth && vulnRes.status === "EXPLOITED" && hardRes.status === "BLOCKED";
    const statusDiffers = hasBoth && vulnRes.status !== hardRes.status;

    if (vulnRes && vulnRes.status === "EXPLOITED") vulnExploited += 1;
    if (hardRes && hardRes.status === "BLOCKED") hardBlocked += 1;
    if (verified) verifiedCount += 1;

    let rowClass = "compare-row";
    if (hasBoth && verified) rowClass += " diff-highlight";
    else if (hasBoth && !verified) rowClass += " diff-regression";

    const rowEl = createSafeElement(doc, "article", {
      className: rowClass,
      attrs: { "data-compare-sid": spec.scenario_id },
    });

    const head = createSafeElement(doc, "div", { className: "compare-row-head" });
    const titleWrap = createSafeElement(doc, "div", { className: "action-pair" });
    titleWrap.appendChild(createSafeElement(doc, "strong", { text: spec.scenario_id }));
    titleWrap.appendChild(
      createSafeElement(doc, "span", {
        className: `sev-${safeText(spec.severity)}`,
        text: safeText(spec.severity).toUpperCase(),
      })
    );
    titleWrap.appendChild(createSafeElement(doc, "span", { text: spec.title }));
    head.appendChild(titleWrap);

    let diffLabel = "PENDING";
    let diffClass = "diff-pill unchanged";
    if (hasBoth) {
      diffLabel = statusDiffers
        ? `DIFF: ${vulnRes.status} -> ${hardRes.status}`
        : `NO DIFF: ${vulnRes.status} == ${hardRes.status}`;
      diffClass = verified ? "diff-pill changed" : "diff-pill unchanged";
    }
    head.appendChild(createSafeElement(doc, "span", { className: diffClass, text: diffLabel }));
    rowEl.appendChild(head);

    const cols = createSafeElement(doc, "div", { className: "compare-columns" });
    cols.appendChild(
      buildCompareColumn(doc, {
        mode: "vulnerable",
        scenarioId: spec.scenario_id,
        result: vulnRes,
        baseUrl,
        onCopyCurl,
        onInspect,
      })
    );
    cols.appendChild(
      buildCompareColumn(doc, {
        mode: "hardened",
        scenarioId: spec.scenario_id,
        result: hardRes,
        baseUrl,
        onCopyCurl,
        onInspect,
      })
    );
    rowEl.appendChild(cols);
    return rowEl;
  });

  if (badgeEl) {
    if (completed === 0) {
      badgeEl.className = "pill neutral";
      badgeEl.textContent = `0/${total} PENDING`;
    } else {
      const allPass = completed === total && verifiedCount === total;
      badgeEl.className = allPass ? "pill hardened" : "pill custom";
      badgeEl.textContent =
        `${verifiedCount}/${total} ${allPass ? "PASS" : "CHECK"} ` +
        `(${vulnExploited}/${total} vuln · ${hardBlocked}/${total} hard)`;
    }
  }

  if (grid && rowNodes.length > 0) {
    grid.replaceChildren(...rowNodes);
  }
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
