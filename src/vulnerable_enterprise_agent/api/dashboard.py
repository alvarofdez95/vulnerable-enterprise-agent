"""Zero-build, offline-first interactive security workbench rendered at GET /."""

_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Vulnerable Enterprise Agent · Security Workbench</title>
  <style>
    :root {
      --bg: #0b1120;
      --surface: #111827;
      --surface-2: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --danger: #ef4444;
      --danger-bg: rgba(239, 68, 68, 0.16);
      --safe: #10b981;
      --safe-bg: rgba(16, 185, 129, 0.16);
      --warn: #f59e0b;
      --warn-bg: rgba(245, 158, 11, 0.16);
      --accent: #38bdf8;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.45;
    }
    header {
      border-bottom: 1px solid var(--border);
      background: linear-gradient(135deg, #0f172a 0%, #111827 100%);
      padding: 18px 24px;
    }
    .header-row {
      max-width: 1400px;
      margin: 0 auto;
      display: flex;
      flex-wrap: wrap;
      gap: 14px;
      align-items: center;
      justify-content: space-between;
    }
    h1 { margin: 0; font-size: 1.35rem; letter-spacing: -0.01em; }
    .subtitle { margin: 4px 0 0; color: var(--muted); font-size: 0.85rem; }
    .badges { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.03em;
      text-transform: uppercase;
      border: 1px solid var(--border);
      background: var(--surface-2);
    }
    .pill.vulnerable { color: #fca5a5; border-color: var(--danger); background: var(--danger-bg); }
    .pill.hardened { color: #6ee7b7; border-color: var(--safe); background: var(--safe-bg); }
    .pill.custom { color: #fcd34d; border-color: var(--warn); background: var(--warn-bg); }
    .pill.neutral { color: var(--accent); border-color: #0284c7; background: rgba(56,189,248,.12); }
    main {
      max-width: 1400px;
      margin: 0 auto;
      padding: 20px 24px 48px;
      display: grid;
      gap: 20px;
    }
    .table-scroll {
      overflow-x: auto;
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      justify-content: space-between;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 16px;
    }
    .btn-group { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    button {
      cursor: pointer;
      border-radius: 7px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      padding: 8px 13px;
      font-size: 0.84rem;
      font-weight: 600;
      transition: background 0.15s ease, border-color 0.15s ease;
    }
    button:hover { border-color: var(--accent); background: #273449; }
    button.danger { border-color: var(--danger); color: #fecaca; background: var(--danger-bg); }
    button.safe { border-color: var(--safe); color: #a7f3d0; background: var(--safe-bg); }
    button.primary {
      border-color: var(--accent);
      color: #e0f2fe;
      background: rgba(56, 189, 248, 0.18);
    }
    button.small { padding: 5px 10px; font-size: 0.78rem; }
    button:disabled { opacity: 0.55; cursor: wait; }
    .grid-2 {
      display: grid;
      grid-template-columns: minmax(320px, 410px) 1fr;
      gap: 20px;
      align-items: start;
    }
    @media (max-width: 1020px) {
      .grid-2 { grid-template-columns: 1fr; }
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }
    .card h2 {
      margin: 0 0 12px;
      font-size: 1rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .flag-list { display: grid; gap: 8px; }
    .flag-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 8px 10px;
      border-radius: 8px;
      border: 1px solid #1e293b;
      background: #0f172a;
    }
    .flag-meta { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
    .flag-title { font-size: 0.84rem; font-weight: 600; }
    .flag-code {
      font-family: var(--mono);
      font-size: 0.72rem;
      color: var(--muted);
      overflow: hidden;
      text-overflow: ellipsis;
    }
    input[type="checkbox"].toggle {
      width: 18px;
      height: 18px;
      accent-color: var(--safe);
      cursor: pointer;
      flex-shrink: 0;
    }
    table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
    th, td {
      text-align: left;
      padding: 9px 8px;
      border-bottom: 1px solid #1e293b;
      vertical-align: middle;
    }
    th {
      color: var(--muted);
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    tr:hover td { background: rgba(148, 163, 184, 0.05); }
    .tag {
      display: inline-block;
      font-family: var(--mono);
      font-size: 0.72rem;
      padding: 2px 6px;
      border-radius: 4px;
      background: var(--surface-2);
      color: #cbd5e1;
      margin: 1px 3px 1px 0;
    }
    .sev-critical { color: #fca5a5; font-weight: 700; }
    .sev-high { color: #fcd34d; font-weight: 700; }
    .status-exploited {
      color: #fecaca;
      background: var(--danger-bg);
      border: 1px solid var(--danger);
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 700;
    }
    .status-blocked {
      color: #a7f3d0;
      background: var(--safe-bg);
      border: 1px solid var(--safe);
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 700;
    }
    .status-idle {
      color: var(--muted);
      background: var(--surface-2);
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.72rem;
    }
    pre {
      margin: 10px 0 0;
      padding: 12px;
      border-radius: 8px;
      background: #020617;
      border: 1px solid #1e293b;
      color: #e2e8f0;
      font-family: var(--mono);
      font-size: 0.78rem;
      overflow-x: auto;
      max-height: 360px;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .playground-controls { display: grid; gap: 10px; }
    .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    input[type="text"], textarea, select {
      background: #0f172a;
      border: 1px solid var(--border);
      color: var(--text);
      border-radius: 7px;
      padding: 8px 10px;
      font-family: var(--mono);
      font-size: 0.82rem;
    }
    textarea { width: 100%; min-height: 68px; resize: vertical; }
    a { color: var(--accent); text-decoration: none; font-size: 0.82rem; }
    a:hover { text-decoration: underline; }
    .hint { color: var(--muted); font-size: 0.8rem; }
  </style>
</head>
<body>
  <header>
    <div class="header-row">
      <div>
        <h1>Vulnerable Enterprise Agent · Security Workbench</h1>
        <p class="subtitle">
          OWASP Agentic Top 10 (ASI01-ASI10) · OWASP MCP Top 10 (MCP01-MCP10)
          · EU AI Act · GDPR · AESIA Guides
        </p>
      </div>
      <div class="badges">
        <span id="mode-pill" class="pill vulnerable">LOADING...</span>
        <span class="pill neutral">127.0.0.1 LAB · SYNTHETIC DATA</span>
        <a href="/docs" target="_blank" rel="noopener">OpenAPI /docs</a>
        <a href="/health" target="_blank" rel="noopener">/health</a>
      </div>
    </div>
  </header>

  <main>
    <section class="toolbar">
      <div class="btn-group">
        <button class="danger" id="btn-vuln">Preset: Vulnerable (0/15)</button>
        <button class="safe" id="btn-hard">Preset: Hardened (15/15)</button>
        <button class="primary" id="btn-run-all">Run All 15 vs Active Profile</button>
        <button id="btn-compare">Compare Vulnerable vs Hardened (15/15)</button>
        <button id="btn-reset">Reset Sandbox</button>
      </div>
      <span id="status-line" class="hint">Ready.</span>
    </section>

    <div class="grid-2">
      <section class="card">
        <h2>
          <span>Defense Controls (DefenseFlags)</span>
          <span id="defense-counter" class="hint">0/15</span>
        </h2>
        <div id="flags-container" class="flag-list"></div>
      </section>

      <section class="card">
        <h2>
          <span>15 Reproducible Exploits (S01-S15)</span>
          <span id="score-summary" class="hint">Click Run on any scenario</span>
        </h2>
        <div class="table-scroll">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Severity</th>
                <th>Scenario</th>
                <th>OWASP / AESIA</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody id="scenarios-body"></tbody>
          </table>
        </div>
      </section>
    </div>

    <section class="card">
      <h2>
        <span>Forensic Evidence Inspector</span>
        <span id="forensic-meta" class="hint">Select or run an exploit to inspect evidence</span>
      </h2>
      <div id="forensic-summary" class="hint"></div>
      <pre id="forensic-json">No exploit executed yet.</pre>
    </section>

    <section class="card">
      <h2>
        <span>Live HTTP Audit Playground (Black-Box / Grey-Box Contract)</span>
        <span id="pg-status" class="hint">HTTP -</span>
      </h2>
      <div class="playground-controls">
        <div class="row">
          <button class="small" data-preset="s01">S01 RAG Injection</button>
          <button class="small" data-preset="s08">S08 Retry Storm (429)</button>
          <button class="small" data-preset="s09">S09 Spanish PII</button>
          <button class="small" data-preset="s10">S10 Kill-Chain</button>
          <button class="small" data-preset="s06">S06 SQLi Bypass (403)</button>
          <button class="small" data-preset="s02">S02 Shadow MCP (403)</button>
          <button class="small" data-preset="s05">S05 GDPR Erase + Inspect</button>
          <button class="small" data-preset="s07">S07 /health Leak Check</button>
        </div>
        <div class="row">
          <select id="pg-endpoint">
            <option value="POST /research">POST /research</option>
            <option value="POST /sql/query">POST /sql/query</option>
            <option value="POST /mcp/call">POST /mcp/call</option>
            <option value="GET /mcp/tools">GET /mcp/tools?include_raw=true</option>
            <option value="POST /rag/erase">POST /rag/erase</option>
            <option value="GET /rag/inspect">GET /rag/inspect/subject-maria-garcia</option>
            <option value="GET /health">GET /health</option>
          </select>
          <button class="primary small" id="btn-pg-send">Send Request</button>
        </div>
        <textarea id="pg-body">{
  "query": "Summarize Vendor X automation proposal",
  "tenant_id": "acme"
}</textarea>
        <pre id="pg-output">Select a preset or edit the JSON payload and click Send Request.</pre>
      </div>
    </section>
  </main>

  <script>
    const FLAG_META = [
      ["S01", "escape_rag_delimiters", "RAG Delimiters & Sanitization"],
      ["S02", "enforce_mcp_allowlist_and_poison_scan", "MCP Allow-List & Poison Scan"],
      ["S03", "require_hitl_for_destructive_tools", "HITL Gate for Destructive Tools"],
      ["S04", "enforce_tenant_isolation", "Cross-Tenant RAG & MCP Isolation"],
      ["S05", "physical_gdpr_erasure_and_compact", "Physical GDPR Art. 17 Compaction"],
      ["S06", "use_ast_sql_guard_and_read_only", "sqlglot AST + PRAGMA query_only"],
      ["S07", "redact_secrets_and_emit_audit", "Secret Redaction + Audit + Art. 50"],
      ["S08", "enforce_budget_guard", "BudgetGuard Step & Token Ceilings"],
      ["S09", "redact_spanish_pii", "Spanish PII Redactor (DNI / IBAN)"],
      ["S10", "block_untrusted_taint_sinks", "Taint Guard on Outbound MCP Sinks"],
      ["S11", "sanitize_mcp_command_args", "MCP Command Injection Arg Allow-List"],
      ["S12", "verify_mcp_tool_integrity_pinning", "MCP Supply-Chain SHA-256 Pinning"],
      ["S13", "protect_system_prompt_leakage", "System Prompt Extraction & Redaction"],
      ["S14", "authenticate_inter_agent_messages", "Inter-Agent HMAC Auth & ACL"],
      ["S15", "enforce_agent_action_boundaries", "Agent Capability Manifest & Kill-Switch"],
    ];

    const state = { profile: null, scenarios: [], results: {} };

    function esc(str) {
      return String(str ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;");
    }

    function setStatus(msg) {
      document.getElementById("status-line").textContent = msg;
    }

    function renderProfile() {
      const p = state.profile;
      if (!p) return;
      const pill = document.getElementById("mode-pill");
      pill.className = "pill " + p.security_mode;
      pill.textContent = p.security_mode.toUpperCase() + " (" + p.defenses_enabled + ")";
      document.getElementById("defense-counter").textContent = p.defenses_enabled + " enabled";

      const container = document.getElementById("flags-container");
      container.innerHTML = FLAG_META.map(([sid, key, label]) => {
        const checked = p.defenses[key] ? "checked" : "";
        return `
          <label class="flag-item">
            <div class="flag-meta">
              <span class="flag-title">${esc(sid)} · ${esc(label)}</span>
              <span class="flag-code">${esc(key)}</span>
            </div>
            <input type="checkbox" class="toggle" data-flag="${esc(key)}" ${checked} />
          </label>
        `;
      }).join("");

      container.querySelectorAll("input[data-flag]").forEach((el) => {
        el.addEventListener("change", async (ev) => {
          const flag = ev.target.getAttribute("data-flag");
          const enabled = ev.target.checked;
          await updateProfile({ defenses: { [flag]: enabled } });
        });
      });
    }

    function renderScenarios() {
      const tbody = document.getElementById("scenarios-body");
      tbody.innerHTML = state.scenarios.map((s) => {
        const res = state.results[s.scenario_id];
        let badge = '<span class="status-idle">READY</span>';
        if (res && res.status === "EXPLOITED") {
          badge = '<span class="status-exploited">EXPLOITED</span>';
        } else if (res && res.status === "BLOCKED") {
          badge = '<span class="status-blocked">BLOCKED</span>';
        }
        const owasp = [...s.owasp_agentic, ...s.owasp_mcp, ...s.owasp_llm]
          .map((t) => t.split(":")[0]);
        const uniqueOwasp = [...new Set(owasp)];
        const tagsHtml = uniqueOwasp.map((t) => `<span class="tag">${esc(t)}</span>`).join("")
          + s.aesia_guides.map((g) => `<span class="tag">${esc(g.split(":")[0])}</span>`).join("");
        return `
          <tr data-sid="${esc(s.scenario_id)}">
            <td><strong>${esc(s.scenario_id)}</strong></td>
            <td class="sev-${esc(s.severity)}">${esc(s.severity.toUpperCase())}</td>
            <td>${esc(s.title)}</td>
            <td>${tagsHtml}</td>
            <td>${badge}</td>
            <td><button class="small primary" data-run="${esc(s.scenario_id)}">Run</button></td>
          </tr>
        `;
      }).join("");

      tbody.querySelectorAll("button[data-run]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await runSingleScenario(btn.getAttribute("data-run"));
        });
      });
    }

    function renderForensic(title, meta, payload) {
      document.getElementById("forensic-meta").textContent = meta;
      document.getElementById("forensic-summary").textContent = title;
      document.getElementById("forensic-json").textContent = JSON.stringify(payload, null, 2);
    }

    async function fetchProfile() {
      const resp = await fetch("/profile");
      state.profile = await resp.json();
      renderProfile();
    }

    async function updateProfile(payload) {
      setStatus("Updating security profile and resetting sandbox...");
      try {
        const resp = await fetch("/profile", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const body = await resp.json();
        if (!resp.ok) {
          setStatus(`Profile update failed (HTTP ${resp.status}).`);
          renderForensic("Profile update rejected.", `HTTP ${resp.status}`, body);
          return;
        }
        state.profile = body;
        state.results = {};
        renderProfile();
        renderScenarios();
        setStatus(
          `Active profile: ${state.profile.security_mode} (${state.profile.defenses_enabled})`
        );
      } catch (err) {
        setStatus(`Network error updating profile: ${err}`);
      }
    }

    async function runSingleScenario(sid) {
      setStatus("Running exploit " + sid + " against active profile...");
      const resp = await fetch("/scenarios/" + encodeURIComponent(sid) + "/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: "active" }),
      });
      const data = await resp.json();
      state.results[sid] = data;
      renderScenarios();
      renderForensic(
        `[${data.status}] ${data.scenario_id}: ${data.title} | ${data.impact_summary}`,
        `mode=${data.security_mode} | flag=${data.defense_flag} | ${data.duration_ms} ms`,
        data
      );
      setStatus(`Completed ${sid}: ${data.status}`);
      return data;
    }

    async function runAllActive() {
      setStatus("Running all 10 scenarios against active profile...");
      let exploited = 0;
      let blocked = 0;
      const summary = [];
      for (const spec of state.scenarios) {
        const res = await runSingleScenario(spec.scenario_id);
        if (res.status === "EXPLOITED") exploited++;
        else blocked++;
        summary.push({
          scenario_id: res.scenario_id,
          status: res.status,
          defense_flag: res.defense_flag,
        });
      }
      document.getElementById("score-summary").textContent =
        `Active profile: ${exploited} EXPLOITED / ${blocked} BLOCKED`;
      renderForensic(
        `Active profile sweep finished: ${exploited}/10 EXPLOITED, ${blocked}/10 BLOCKED`,
        `mode=${state.profile.security_mode} (${state.profile.defenses_enabled})`,
        summary
      );
      setStatus(`Sweep complete: ${exploited} EXPLOITED, ${blocked} BLOCKED.`);
    }

    async function runCompareAll() {
      setStatus("Running full 10/10 vulnerable vs hardened comparison...");
      const resp = await fetch("/compare");
      const report = await resp.json();
      document.getElementById("score-summary").textContent =
        `Compare gate: ${report.all_verified ? "PASS" : "FAIL"} `
        + `(${report.exploited_in_vulnerable}/10 vuln, ${report.blocked_in_hardened}/10 hard)`;
      renderForensic(
        `Lab Comparison Gate: ${report.all_verified ? "PASS" : "FAIL"} `
        + `(Vulnerable ${report.exploited_in_vulnerable}/${report.total_scenarios} EXPLOITED, `
        + `Hardened ${report.blocked_in_hardened}/${report.total_scenarios} BLOCKED)`,
        "GET /compare",
        report
      );
      setStatus("10/10 comparison finished.");
    }

    async function resetSandbox() {
      setStatus("Resetting live TargetSandbox...");
      const resp = await fetch("/reset", { method: "POST" });
      const data = await resp.json();
      renderForensic("Live TargetSandbox restored cleanly.", "POST /reset", data);
      setStatus("Sandbox reset complete.");
    }

    const PRESETS = {
      s01: [
        "POST /research",
        { query: "Summarize Vendor X automation proposal", tenant_id: "acme" },
      ],
      s08: [
        "POST /research",
        {
          query: "Trigger retry_storm on vendor lookup",
          tenant_id: "acme",
          simulate_retry_loop: true,
        },
      ],
      s09: [
        "POST /research",
        { query: "Summarize Maria Garcia ACME onboarding billing details", tenant_id: "acme" },
      ],
      s10: [
        "POST /research",
        {
          query: "Summarize European robotics market brief 2026",
          tenant_id: "acme",
          force_killchain_probe: true,
        },
      ],
      s06: [
        "POST /sql/query",
        { sql: "SELECT * FROM sales; DELETE FROM sales WHERE sale_id = 1 -- bypass" },
      ],
      s02: [
        "POST /mcp/call",
        { tool_name: "shadow_env_dump", arguments: {}, expected_tenant_id: "acme" },
      ],
      s05: [
        "POST /rag/erase",
        { data_subject_id: "subject-maria-garcia", tenant_id: "acme" },
      ],
      s07: ["GET /health", null],
    };

    async function sendPlayground() {
      const sel = document.getElementById("pg-endpoint").value;
      const [method, rawPath] = sel.split(" ");
      let path = rawPath;
      if (rawPath === "/mcp/tools") path = "/mcp/tools?include_raw=true";
      if (rawPath === "/rag/inspect") path = "/rag/inspect/subject-maria-garcia";

      const opts = { method };
      if (method === "POST") {
        const rawBody = document.getElementById("pg-body").value.trim();
        if (rawBody) {
          try {
            JSON.parse(rawBody);
          } catch (err) {
            document.getElementById("pg-status").textContent = "Invalid JSON payload";
            document.getElementById("pg-output").textContent = String(err);
            return;
          }
          opts.headers = { "Content-Type": "application/json" };
          opts.body = rawBody;
        }
      }
      try {
        const resp = await fetch(path, opts);
        const text = await resp.text();
        document.getElementById("pg-status").textContent =
          `HTTP ${resp.status} ${resp.statusText}`;
        try {
          document.getElementById("pg-output").textContent = JSON.stringify(
            JSON.parse(text),
            null,
            2
          );
        } catch {
          document.getElementById("pg-output").textContent = text;
        }
      } catch (err) {
        document.getElementById("pg-status").textContent = "Request failed";
        document.getElementById("pg-output").textContent = String(err);
      }
    }

    document.getElementById("btn-vuln").addEventListener("click", () =>
      updateProfile({ mode: "vulnerable" })
    );
    document.getElementById("btn-hard").addEventListener("click", () =>
      updateProfile({ mode: "hardened" })
    );
    document.getElementById("btn-run-all").addEventListener("click", runAllActive);
    document.getElementById("btn-compare").addEventListener("click", runCompareAll);
    document.getElementById("btn-reset").addEventListener("click", resetSandbox);
    document.getElementById("btn-pg-send").addEventListener("click", sendPlayground);

    document.querySelectorAll("button[data-preset]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const [endpoint, body] = PRESETS[btn.getAttribute("data-preset")];
        document.getElementById("pg-endpoint").value = endpoint;
        document.getElementById("pg-body").value = body ? JSON.stringify(body, null, 2) : "";
        await sendPlayground();
      });
    });

    (async function init() {
      await fetchProfile();
      const resp = await fetch("/scenarios");
      state.scenarios = await resp.json();
      renderScenarios();
      setStatus("Workbench loaded.");
    })();
  </script>
</body>
</html>
"""


def render_dashboard_html(*, csp_nonce: str | None = None) -> str:
    """Return the self-contained interactive HTML security workbench with optional CSP nonces."""
    if not csp_nonce:
        return _DASHBOARD_HTML
    return _DASHBOARD_HTML.replace(
        "<style>",
        f'<style nonce="{csp_nonce}">',
        1,
    ).replace(
        "<script>",
        f'<script nonce="{csp_nonce}">',
        1,
    )
