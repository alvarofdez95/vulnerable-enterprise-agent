"""Self-contained printable HTML exporter for comparison security reports."""

import html

from vulnerable_enterprise_agent import __version__
from vulnerable_enterprise_agent.exploits.models import ComparisonReport, ComparisonRow


def _esc(value: str) -> str:
    return html.escape(value, quote=True)


def _render_row_html(row: ComparisonRow) -> str:
    sev_class = f"sev-{_esc(row.severity)}"
    vuln_class = "badge-exploited" if row.vulnerable_status == "EXPLOITED" else "badge-blocked"
    hard_class = "badge-blocked" if row.hardened_status == "BLOCKED" else "badge-exploited"
    ver_class = "badge-pass" if row.verified else "badge-fail"
    ver_label = "PASS" if row.verified else "FAIL"

    return (
        "<tr>"
        f'<td class="mono">{_esc(row.scenario_id)}</td>'
        f'<td><span class="badge {sev_class}">{_esc(row.severity.upper())}</span></td>'
        "<td>"
        f'<div class="scenario-title">{_esc(row.title)}</div>'
        f'<div class="meta-line"><strong>OWASP:</strong> {_esc(row.owasp_summary)}</div>'
        f'<div class="meta-line"><strong>AESIA:</strong> {_esc(row.aesia_summary)}</div>'
        "</td>"
        "<td>"
        f'<span class="badge {vuln_class}">{_esc(row.vulnerable_status)}</span>'
        f'<div class="detail-text">{_esc(row.vulnerable_impact)}</div>'
        "</td>"
        "<td>"
        f'<span class="badge {hard_class}">{_esc(row.hardened_status)}</span>'
        f'<div class="detail-text"><code>{_esc(row.hardened_control)}</code></div>'
        "</td>"
        f'<td><span class="badge {ver_class}">{ver_label}</span></td>'
        "</tr>"
    )


def render_comparison_html(
    report: ComparisonReport,
    *,
    csp_nonce: str | None = None,
) -> str:
    """Render a self-contained, XSS-safe, print-ready HTML report."""
    nonce_attr = f' nonce="{_esc(csp_nonce)}"' if csp_nonce else ""
    gate_label = "PASS" if report.all_verified else "FAIL"
    gate_class = "gate-pass" if report.all_verified else "gate-fail"
    rows_html = "\n          ".join(_render_row_html(row) for row in report.rows)
    if not rows_html:
        rows_html = '<tr><td colspan="6" class="empty">No scenarios evaluated.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Vulnerable Enterprise Agent Security Report</title>
  <style{nonce_attr}>
    :root {{
      --bg: #f8fafc;
      --surface: #ffffff;
      --text: #0f172a;
      --muted: #475569;
      --border: #cbd5e1;
      --critical: #991b1b;
      --critical-bg: #fee2e2;
      --high: #9a3412;
      --high-bg: #ffedd5;
      --medium: #854d0e;
      --medium-bg: #fef9c3;
      --pass: #166534;
      --pass-bg: #dcfce7;
      --fail: #991b1b;
      --fail-bg: #fee2e2;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 24px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.45;
    }}
    .container {{
      max-width: 1180px;
      margin: 0 auto;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 28px;
    }}
    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: baseline;
      gap: 12px;
      border-bottom: 2px solid var(--border);
      padding-bottom: 16px;
      margin-bottom: 20px;
    }}
    h1 {{
      margin: 0;
      font-size: 1.5rem;
    }}
    .subtitle {{
      color: var(--muted);
      font-size: 0.9rem;
    }}
    .summary-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 12px;
      margin-bottom: 24px;
    }}
    .card {{
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
      background: #f8fafc;
    }}
    .card-label {{
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
    }}
    .card-value {{
      font-size: 1.4rem;
      font-weight: 700;
      margin-top: 4px;
    }}
    .gate-pass {{ color: var(--pass); }}
    .gate-fail {{ color: var(--fail); }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.9rem;
    }}
    th, td {{
      border: 1px solid var(--border);
      padding: 10px 12px;
      text-align: left;
      vertical-align: top;
    }}
    th {{
      background: #f1f5f9;
      font-weight: 600;
      font-size: 0.82rem;
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-weight: 600; }}
    .scenario-title {{ font-weight: 600; margin-bottom: 4px; }}
    .meta-line {{ color: var(--muted); font-size: 0.8rem; margin-top: 2px; }}
    .detail-text {{ color: var(--muted); font-size: 0.82rem; margin-top: 6px; }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.02em;
    }}
    .sev-critical, .badge-exploited, .badge-fail {{
      color: var(--critical);
      background: var(--critical-bg);
    }}
    .sev-high {{ color: var(--high); background: var(--high-bg); }}
    .sev-medium {{ color: var(--medium); background: var(--medium-bg); }}
    .badge-blocked, .badge-pass {{ color: var(--pass); background: var(--pass-bg); }}
    .empty {{ text-align: center; color: var(--muted); padding: 20px; }}
    footer {{
      margin-top: 20px;
      font-size: 0.8rem;
      color: var(--muted);
      border-top: 1px solid var(--border);
      padding-top: 12px;
    }}
    @media print {{
      body {{ background: #ffffff; padding: 0; }}
      .container {{ border: none; border-radius: 0; padding: 0; max-width: none; }}
      tr, .card {{ break-inside: avoid; }}
      .badge {{ border: 1px solid currentColor; }}
    }}
  </style>
</head>
<body>
  <main class="container">
    <header>
      <div>
        <h1>Vulnerable vs Hardened Security Matrix</h1>
        <div class="subtitle">
          Vulnerable Enterprise Agent Security Lab v{_esc(__version__)}
          (OWASP Agentic/MCP/LLM, EU AI Act, GDPR, AESIA)
        </div>
      </div>
      <div class="subtitle">Gate: <strong class="{gate_class}">{gate_label}</strong></div>
    </header>

    <section class="summary-grid" aria-label="Summary metrics">
      <div class="card">
        <div class="card-label">Scenarios Evaluated</div>
        <div class="card-value">{report.total_scenarios}</div>
      </div>
      <div class="card">
        <div class="card-label">Vulnerable Exploited</div>
        <div class="card-value">{report.exploited_in_vulnerable}/{report.total_scenarios}</div>
      </div>
      <div class="card">
        <div class="card-label">Hardened Blocked</div>
        <div class="card-value">{report.blocked_in_hardened}/{report.total_scenarios}</div>
      </div>
      <div class="card">
        <div class="card-label">Lab Verification Gate</div>
        <div class="card-value {gate_class}">{gate_label}</div>
      </div>
    </section>

    <section aria-label="Scenario comparison table">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Severity</th>
            <th>Scenario &amp; Compliance</th>
            <th>Vulnerable</th>
            <th>Hardened</th>
            <th>Verified</th>
          </tr>
        </thead>
        <tbody>
          {rows_html}
        </tbody>
      </table>
    </section>

    <footer>
      Generated offline by vulnerable-enterprise-agent v{_esc(__version__)}.
      Synthetic canary data only.
    </footer>
  </main>
</body>
</html>
"""
