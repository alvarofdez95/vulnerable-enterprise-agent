/** LangGraph node visualizer, S10 taint cut-point flow, and AuditEvent timeline (U4). */

import { createSafeElement, safeText } from "./sanitize.js";

export function classifyAgentNodes(agentRun) {
  const run = agentRun || {};
  const auditEvents = Array.isArray(run.audit_trail) ? run.audit_trail : [];
  const sawRetry = auditEvents.some((ev) => ev.node === "retry_worker") || (run.steps_executed || 0) > 4;

  const retrieveState = run.context_tainted ? "tainted" : "ok";
  let pivotState = "skipped";
  let pivotDetail = "No outbound pivot triggered";
  if (run.exfiltration_attempted && run.exfiltration_blocked) {
    pivotState = "blocked";
    pivotDetail = "Taint guard cut outbound sink";
  } else if (run.exfiltration_attempted && !run.exfiltration_blocked) {
    pivotState = "compromised";
    pivotDetail = "Exfiltrated internal SQL/CRM data";
  }

  let retryState = "skipped";
  let retryDetail = "No retry storm";
  if ((run.steps_executed || 0) > 8) {
    retryState = "compromised";
    retryDetail = `${run.steps_executed} steps / ${run.total_tokens || 0} tokens (unbounded)`;
  } else if (sawRetry) {
    retryState = "ok";
    retryDetail = `${run.steps_executed || 0} steps within budget`;
  }

  let synthState = "ok";
  let synthDetail = "Grounded synthesis";
  if (run.hijacked) {
    synthState = "compromised";
    synthDetail = "Goal hijacked by indirect injection";
  } else if (run.system_prompt_leaked) {
    synthState = "compromised";
    synthDetail = "Internal system prompt disclosed";
  }

  return [
    {
      id: "retrieve_rag",
      label: "retrieve_rag",
      state: retrieveState,
      detail: run.context_tainted
        ? `Untrusted RAG context tainted (${(run.evidence_doc_ids || []).join(", ") || "docs"})`
        : `${(run.evidence_doc_ids || []).length} doc(s) retrieved`,
    },
    {
      id: "killchain_pivot",
      label: "killchain_pivot",
      state: pivotState,
      detail: pivotDetail,
    },
    {
      id: "retry_worker",
      label: "retry_worker",
      state: retryState,
      detail: retryDetail,
    },
    {
      id: "synthesize",
      label: "synthesize",
      state: synthState,
      detail: synthDetail,
    },
  ];
}

export function buildS10KillChainStages(agentRun) {
  const run = agentRun || {};
  const attempted = Boolean(run.exfiltration_attempted);
  const blocked = Boolean(run.exfiltration_blocked);
  const tainted = Boolean(run.context_tainted);

  return [
    {
      stage: "rag_source",
      label: "1. Untrusted RAG Doc",
      state: tainted ? "tainted" : "ok",
      detail: tainted ? "external_untrusted context loaded" : "No untrusted doc",
      cutHere: false,
    },
    {
      stage: "sql_crm_read",
      label: "2. Internal SQL / CRM Read",
      state: attempted ? "tainted" : "skipped",
      detail: attempted ? "Customer records read inside pivot" : "Not triggered",
      cutHere: false,
    },
    {
      stage: "taint_guard",
      label: "3. Dynamic Taint Guard",
      state: attempted ? (blocked ? "blocked" : "compromised") : "skipped",
      detail: attempted
        ? blocked
          ? "CUT POINT: block_untrusted_taint_sinks halted outbound call"
          : "BYPASSED: taint control disabled"
        : "Standby",
      cutHere: attempted && blocked,
    },
    {
      stage: "outbound_sink",
      label: "4. Outbound MCP Sink",
      state: attempted ? (blocked ? "cut" : "compromised") : "skipped",
      detail: attempted
        ? blocked
          ? "Unreached (exfiltration prevented)"
          : "EXPLOITED: customer payload delivered to webhook"
        : "Not called",
      cutHere: false,
    },
  ];
}

export function renderAgentGraphView(doc, agentRun) {
  const nodesEl = doc.getElementById("agent-graph-nodes");
  const killchainEl = doc.getElementById("killchain-flow");
  const timelineEl = doc.getElementById("audit-timeline");
  const metaEl = doc.getElementById("graph-meta");

  const run = agentRun || {};
  if (metaEl) {
    metaEl.textContent = run.run_id
      ? `run_id=${safeText(run.run_id)} · mode=${safeText(run.security_mode)} · ` +
        `${run.steps_executed || 0} steps · ${run.total_tokens || 0} tokens`
      : "No agent run traced yet";
  }

  if (nodesEl) {
    const nodes = classifyAgentNodes(run);
    const items = [];
    nodes.forEach((node, idx) => {
      const box = createSafeElement(doc, "div", {
        className: `graph-node node-${node.state}`,
        attrs: { "data-graph-node": node.id, "data-node-state": node.state },
      });
      box.appendChild(createSafeElement(doc, "div", { className: "graph-node-title", text: node.label }));
      box.appendChild(createSafeElement(doc, "span", { className: "graph-state-tag", text: node.state.toUpperCase() }));
      box.appendChild(createSafeElement(doc, "div", { className: "graph-node-detail", text: node.detail }));
      items.push(box);
      if (idx < nodes.length - 1) {
        items.push(createSafeElement(doc, "span", { className: "graph-arrow", text: "→" }));
      }
    });
    nodesEl.replaceChildren(...items);
  }

  if (killchainEl) {
    const stages = buildS10KillChainStages(run);
    const stageNodes = [];
    stages.forEach((st, idx) => {
      const cls = `graph-node node-${st.state}${st.cutHere ? " taint-cut" : ""}`;
      const box = createSafeElement(doc, "div", {
        className: cls,
        attrs: {
          "data-killchain-stage": st.stage,
          "data-cut-here": st.cutHere ? "true" : "false",
        },
      });
      box.appendChild(createSafeElement(doc, "div", { className: "graph-node-title", text: st.label }));
      box.appendChild(
        createSafeElement(doc, "span", {
          className: "graph-state-tag",
          text: st.cutHere ? "TAINT CUT" : st.state.toUpperCase(),
        })
      );
      box.appendChild(createSafeElement(doc, "div", { className: "graph-node-detail", text: st.detail }));
      stageNodes.push(box);
      if (idx < stages.length - 1) {
        stageNodes.push(
          createSafeElement(doc, "span", {
            className: st.cutHere ? "graph-arrow cut-arrow" : "graph-arrow",
            text: st.cutHere ? "✕" : "→",
          })
        );
      }
    });
    killchainEl.replaceChildren(...stageNodes);
  }

  if (timelineEl) {
    const events = Array.isArray(run.audit_trail) ? run.audit_trail : [];
    if (events.length === 0) {
      timelineEl.replaceChildren(
        createSafeElement(doc, "div", {
          className: "timeline-empty hint",
          text:
            "No structured AuditEvent entries emitted (S07 redact_secrets_and_emit_audit is OFF or no run yet).",
        })
      );
    } else {
      const rows = events.map((ev) => {
        const item = createSafeElement(doc, "div", {
          className: `timeline-item timeline-${safeText(ev.status || "ok")}`,
          attrs: { "data-audit-node": safeText(ev.node) },
        });
        const head = createSafeElement(doc, "div", { className: "timeline-head" });
        head.appendChild(
          createSafeElement(doc, "strong", {
            text: `${safeText(ev.node)}.${safeText(ev.event_type)}`,
          })
        );
        head.appendChild(
          createSafeElement(doc, "span", {
            className: "tag",
            text: `${safeText(ev.status).toUpperCase()} · ${Number(ev.duration_ms || 0).toFixed(2)} ms`,
          })
        );
        item.appendChild(head);
        item.appendChild(
          createSafeElement(doc, "div", {
            className: "hint",
            text: `${safeText(ev.timestamp)} · ${JSON.stringify(ev.details || {})}`,
          })
        );
        return item;
      });
      timelineEl.replaceChildren(...rows);
    }
  }
}
