/** Persisted run history table, filters, Run A vs B diff inspector, and F2 report exports (U6). */

import { createSafeElement, safeText } from "./sanitize.js";

export const REPORT_EXPORTS = [
  { format: "sarif", label: "Download SARIF 2.1.0", filename: "vuln-agent-report.sarif", href: "/compare?format=sarif" },
  { format: "html", label: "Download HTML", filename: "vuln-agent-report.html", href: "/compare?format=html" },
  { format: "json", label: "Download JSON", filename: "vuln-agent-report.json", href: "/compare?format=json" },
  { format: "junit", label: "Download JUnit XML", filename: "vuln-agent-report.xml", href: "/compare?format=junit" },
  { format: "md", label: "Download Markdown", filename: "vuln-agent-report.md", href: "/compare?format=md" },
];

function buildRunStatusPill(doc, status) {
  const upper = safeText(status).toUpperCase();
  if (upper === "EXPLOITED" || upper === "FAIL") {
    return createSafeElement(doc, "span", { className: "status-exploited", text: upper });
  }
  if (upper === "BLOCKED" || upper === "PASS") {
    return createSafeElement(doc, "span", { className: "status-blocked", text: upper });
  }
  return createSafeElement(doc, "span", { className: "status-idle", text: upper || "UNKNOWN" });
}

export function renderHistoryRunsView(
  doc,
  { runs, selectedA, selectedB, onSelectA, onSelectB, onInspectRun }
) {
  const countBadge = doc.getElementById("history-count-badge");
  const tbody = doc.getElementById("history-runs-body");
  const labelA = doc.getElementById("diff-run-a-label");
  const labelB = doc.getElementById("diff-run-b-label");
  const list = Array.isArray(runs) ? runs : [];

  if (countBadge) {
    countBadge.textContent = `${list.length} run${list.length === 1 ? "" : "s"}`;
  }
  if (labelA) {
    labelA.textContent = selectedA ? `Run A: ${safeText(selectedA)}` : "Run A: none";
  }
  if (labelB) {
    labelB.textContent = selectedB ? `Run B: ${safeText(selectedB)}` : "Run B: none";
  }
  if (!tbody) return;

  if (list.length === 0) {
    const emptyTr = createSafeElement(doc, "tr");
    const emptyTd = createSafeElement(doc, "td", {
      className: "hint",
      text: "No persisted runs match the current filters. Run a scenario or comparison to record history.",
      attrs: { colspan: "8" },
    });
    emptyTr.appendChild(emptyTd);
    tbody.replaceChildren(emptyTr);
    return;
  }

  const rows = list.map((run) => {
    const rid = safeText(run.run_id);
    const clsParts = [];
    if (rid === selectedA) clsParts.push("selected-a");
    if (rid === selectedB) clsParts.push("selected-b");

    const tr = createSafeElement(doc, "tr", {
      className: clsParts.join(" "),
      attrs: { "data-run-id": rid },
    });

    const idTd = createSafeElement(doc, "td");
    idTd.appendChild(createSafeElement(doc, "span", { className: "tag", text: rid }));
    tr.appendChild(idTd);

    tr.appendChild(createSafeElement(doc, "td", { text: safeText(run.kind) }));

    const modeTd = createSafeElement(doc, "td");
    modeTd.appendChild(
      createSafeElement(doc, "span", {
        className: `pill ${safeText(run.security_mode)}`,
        text: safeText(run.security_mode),
      })
    );
    tr.appendChild(modeTd);

    tr.appendChild(createSafeElement(doc, "td", { text: run.scenario_id ? safeText(run.scenario_id) : "ALL" }));

    const statusTd = createSafeElement(doc, "td");
    statusTd.appendChild(buildRunStatusPill(doc, run.status));
    tr.appendChild(statusTd);

    tr.appendChild(createSafeElement(doc, "td", { text: safeText(run.defenses_enabled) }));
    tr.appendChild(createSafeElement(doc, "td", { className: "hint", text: safeText(run.created_at) }));

    const actTd = createSafeElement(doc, "td");
    const pair = createSafeElement(doc, "div", { className: "action-pair" });

    const btnA = createSafeElement(doc, "button", {
      className: rid === selectedA ? "small primary" : "small",
      text: "Set A",
      attrs: { type: "button", "data-select-a": rid },
    });
    btnA.addEventListener("click", () => {
      if (typeof onSelectA === "function") onSelectA(rid);
    });
    pair.appendChild(btnA);

    const btnB = createSafeElement(doc, "button", {
      className: rid === selectedB ? "small safe" : "small",
      text: "Set B",
      attrs: { type: "button", "data-select-b": rid },
    });
    btnB.addEventListener("click", () => {
      if (typeof onSelectB === "function") onSelectB(rid);
    });
    pair.appendChild(btnB);

    const btnInspect = createSafeElement(doc, "button", {
      className: "small",
      text: "Inspect",
      attrs: { type: "button", "data-inspect-run": rid },
    });
    btnInspect.addEventListener("click", () => {
      if (typeof onInspectRun === "function") onInspectRun(rid);
    });
    pair.appendChild(btnInspect);

    actTd.appendChild(pair);
    tr.appendChild(actTd);
    return tr;
  });

  tbody.replaceChildren(...rows);
}

export function renderRunDiffView(doc, diffReport) {
  const container = doc.getElementById("history-diff-container");
  if (!container) return;

  if (!diffReport || !diffReport.run_a || !diffReport.run_b) {
    container.replaceChildren(
      createSafeElement(doc, "p", {
        className: "hint",
        text: "Select Run A and Run B from the table above and click Compare Run A vs Run B.",
      })
    );
    return;
  }

  const wrap = createSafeElement(doc, "div", { className: "diff-panel" });

  const header = createSafeElement(doc, "div", { className: "compare-row-head" });
  header.appendChild(
    createSafeElement(doc, "strong", {
      text:
        `A: ${safeText(diffReport.run_a.run_id)} (${safeText(diffReport.run_a.security_mode)}, ` +
        `${safeText(diffReport.run_a.defenses_enabled)}) vs ` +
        `B: ${safeText(diffReport.run_b.run_id)} (${safeText(diffReport.run_b.security_mode)}, ` +
        `${safeText(diffReport.run_b.defenses_enabled)})`,
    })
  );
  header.appendChild(
    createSafeElement(doc, "span", {
      className: diffReport.changed_scenarios_count > 0 ? "diff-pill changed" : "diff-pill unchanged",
      text: `${Number(diffReport.changed_scenarios_count || 0)} scenario change(s)`,
    })
  );
  wrap.appendChild(header);

  const flagEntries = Object.entries(diffReport.defense_changes || {});
  wrap.appendChild(createSafeElement(doc, "div", { className: "graph-section-label", text: "DefenseFlags Changes" }));
  if (flagEntries.length === 0) {
    wrap.appendChild(createSafeElement(doc, "div", { className: "hint", text: "No DefenseFlags differences between Run A and Run B." }));
  } else {
    const flagList = createSafeElement(doc, "div", { className: "diff-flags-list" });
    for (const [flagName, pair] of flagEntries) {
      const fromText = pair && pair.a ? "ON" : "OFF";
      const toText = pair && pair.b ? "ON" : "OFF";
      flagList.appendChild(
        createSafeElement(doc, "span", {
          className: "tag diff-flag-item",
          text: `${safeText(flagName)}: ${fromText} -> ${toText}`,
          attrs: { "data-diff-flag": flagName },
        })
      );
    }
    wrap.appendChild(flagList);
  }

  wrap.appendChild(createSafeElement(doc, "div", { className: "graph-section-label", text: "Scenario Outcome Diff" }));
  const diffs = Array.isArray(diffReport.scenario_diffs) ? diffReport.scenario_diffs : [];
  if (diffs.length === 0) {
    wrap.appendChild(createSafeElement(doc, "div", { className: "hint", text: "No scenario rows to compare." }));
  } else {
    const tbl = createSafeElement(doc, "table");
    const thead = createSafeElement(doc, "thead");
    const headRow = createSafeElement(doc, "tr");
    for (const colTitle of ["Scenario", "Run A", "Run B", "Delta"]) {
      headRow.appendChild(createSafeElement(doc, "th", { text: colTitle }));
    }
    thead.appendChild(headRow);
    tbl.appendChild(thead);

    const tb = createSafeElement(doc, "tbody");
    for (const item of diffs) {
      const row = createSafeElement(doc, "tr", {
        attrs: { "data-diff-scenario": safeText(item.scenario_id) },
      });
      row.appendChild(createSafeElement(doc, "td", { text: safeText(item.scenario_id) }));
      row.appendChild(createSafeElement(doc, "td", { text: item.status_a ? safeText(item.status_a) : "-" }));
      row.appendChild(createSafeElement(doc, "td", { text: item.status_b ? safeText(item.status_b) : "-" }));
      const deltaTd = createSafeElement(doc, "td");
      deltaTd.appendChild(
        createSafeElement(doc, "span", {
          className: item.changed ? "diff-pill changed" : "diff-pill unchanged",
          text: item.changed ? "CHANGED" : "SAME",
        })
      );
      row.appendChild(deltaTd);
      tb.appendChild(row);
    }
    tbl.appendChild(tb);
    wrap.appendChild(tbl);
  }

  container.replaceChildren(wrap);
}
