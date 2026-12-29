# Changelog

All notable changes to `vulnerable-enterprise-agent` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-29

### Added
* **Full OWASP Agentic (`ASI01`-`ASI10`) and OWASP MCP (`MCP01`-`MCP10`) coverage (`S11`-`S15`):**
  * `S11`: MCP tool command injection via `run_diagnostics` (`sanitize_mcp_command_args`).
  * `S12`: MCP supply-chain tampering and post-approval rug pull (`verify_mcp_tool_integrity_pinning`).
  * `S13`: System prompt and internal policy leakage (`LLM07`, `protect_system_prompt_leakage`).
  * `S14`: Insecure inter-agent communication and agent spoofing (`ASI07`, `POST /agents/message`, `authenticate_inter_agent_messages`).
  * `S15`: Human-agent trust exploitation and rogue agent policy override (`ASI09`/`ASI10`, `POST /agents/action`, `enforce_agent_action_boundaries`).
* **Mutation-resilient defenses (`L1`):** Unicode normalization (`target/normalization.py`), zero-width removal, NFKC, Cyrillic/Greek homoglyph folding, Base64/ROT13 inspection, bilingual ES/EN patterns, and a 44-case `pytest -m mutation` suite.
* **Configurable simulator difficulty (`L2`) and optional real LLM mode (`L3`):** `LAB_LLM_COMPLIANCE` (`literal` | `fuzzy`), `LabLLM` provider protocol (`target/llm_providers.py`) with optional `anthropic`/`openai` extras, and `--llm real --runs N --confirm-real-llm` statistical reporting (`exploited_rate`).
* **Cryptographic HITL (`L4`), principal tenant isolation (`L5`), and realistic Spanish PII (`L6`):** single-use HMAC-SHA256 HITL tokens (`POST /hitl/approve`, `vuln-agent approve`), `LAB_TENANT_TOKENS` principal isolation, DNI/NIE mod-23 and EU IBAN mod-97 checksum validation, contextual names/addresses, and `pseudonymize` mode.
* **Lab security hardening (`S1`-`S4`):** role-based Bearer auth (`LAB_ADMIN_TOKEN`, `LAB_VIEWER_TOKEN`), `BrowserProtectionMiddleware` (`Host`, `Origin`, closed CORS, strict CSP3 with per-request nonces), safe-by-default `Dockerfile` (`hardened`, `127.0.0.1`, `ALLOW_REMOTE=false`), and `RequestLimitsMiddleware` (`413` body cap and per-IP `429` rate limiting).
* **External HTTP auditor (`F1`):** `audit_client/` and `vuln-agent audit --url` auditing live remote instances strictly over HTTP.
* **Exportable reports (`F2`):** `reporting/` supporting `sarif` (2.1.0), `junit`, self-contained `html`, `md`, and `json` via CLI and `GET /compare?format=...`.
* **Persistent SQLite run history (`F3`):** `storage/history.py`, `GET /runs`, `GET /runs/{id}`, `GET /runs/diff?a=&b=`, `POST /reset?history=true`, `vuln-agent history`, and Docker volume `lab_history:/data/history`.
* **Custom sandbox payloads & guided CTF mode (`F4`):** bounded `POST /sandbox/documents`, `POST /sandbox/mcp-tools`, `POST /sandbox/preview-context`, and 15-challenge CTF endpoints (`/challenges`, progressive hints, `/submit`, `/scoreboard`).
* **Defense interference matrix (`F5`):** `vuln-agent matrix --flags all --verify` evaluating 32 profiles to ensure flags do not break unrelated controls.
* **Lab observability (`F6`):** Prometheus 0.0.4 `/metrics` endpoint and `/audit/export?format=jsonl|otel` (OpenTelemetry OTLP/JSON).
* **Zero-build modular web workbench (`U1`-`U7`):** extracted ES modules in `api/static/` bundled into the wheel, zero `innerHTML` enforced by static and live Node DOM XSS tests, side-by-side `vulnerable` vs `hardened` view with "Copy as `curl`", LangGraph & S10 taint-cut graph visualizer, payload editor with live `<evidence>` preview, CTF tab, History & Reports tab, WCAG AA light/dark theme, ES/EN i18n, keyboard tablist navigation, sticky active-profile safety banner, and Playwright `@pytest.mark.e2e` test.
* **Strict CI pipeline (`C1`) and documentation (`D1`):** Python 3.12/3.13 matrix, `uv lock --check`, `uv audit --locked`, `--cov-fail-under=95`, mutation suite job, SARIF/JUnit artifacts, live Docker Compose dual-instance audit job, `docs/THREAT_MODEL.md`, and `docs/ADDING_A_SCENARIO.md`.

## [0.1.0] - 2026-12-23

### Added
* Initial dual-mode security laboratory (`vulnerable` vs `hardened`) covering scenarios `S01`-`S10` with 10 granular `DefenseFlags`.
* Resettable `TargetSandbox` with LangGraph agent, dual RAG store, `PIIRedactor`, dual SQLite (`sqlglot` AST vs naive regex), and MCP v2 client/server.
* CLI `vuln-agent` (`list`, `show`, `attack`, `compare --all --verify-lab`) and FastAPI server `vuln-agent-api` bound to `127.0.0.1` with embedded interactive dashboard.
* Non-root multi-stage `Dockerfile`, dual-instance `docker-compose.yml` (`:8001` vs `:8002`), and GitHub Actions CI.
