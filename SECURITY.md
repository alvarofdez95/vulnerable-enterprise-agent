# Security & Ethical Use Policy

## Educational & Authorized Testing Purpose Only

`vulnerable-enterprise-agent` is an intentionally vulnerable security laboratory designed for:

* Learning and demonstrating OWASP Agentic (`ASI01`-`ASI10`), OWASP MCP (`MCP01`-`MCP10`), and OWASP LLM (`LLM01`, `LLM02`, `LLM06`, `LLM07`, `LLM10`) risks across scenarios `S01`-`S15`.
* Validating technical security controls aligned with the EU AI Act, GDPR, and AESIA technical guidelines.
* Testing automated AI security scanners and red-teaming harnesses in controlled environments.

For a full analysis of the laboratory's own attack surface and trust boundaries, see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Mandatory Safety Rules for Running This Lab

1. **Localhost Binding by Default (`127.0.0.1`) and Mandatory Remote Auth:**
   * The HTTP interface (`vuln-agent-api`), `Dockerfile`, and `docker-compose.yml` bind strictly to loopback (`127.0.0.1`) by default.
   * Never expose `SECURITY_MODE=vulnerable` on public interfaces or untrusted shared networks.
   * Binding outside loopback (`127.0.0.1`, `localhost`, `::1`) requires setting **both** `ALLOW_REMOTE=true` and `LAB_ADMIN_TOKEN`; otherwise the server refuses to start.
2. **Control-Plane Authentication and Principal Isolation:**
   * When `LAB_ADMIN_TOKEN` (and optionally read-only `LAB_VIEWER_TOKEN`) is configured, control-plane endpoints (`POST /profile`, `POST /reset`, `POST /hitl/approve`, `POST /scenarios/{id}/run`) require an `admin` Bearer token (`401`/`403` otherwise), while inspection/reporting endpoints (`/profile`, `/scenarios`, `/compare`, `/runs`, `/audit/export`, `/challenges`) enforce at least `viewer` access.
   * `LAB_TENANT_TOKENS` binds Bearer credentials to authenticated tenant principals so `S04` tenant isolation verifies the caller's actual identity rather than trusting client-supplied `tenant_id` parameters.
3. **Browser Protections (`Host`, `Origin`, CORS, CSP3) and Safe Frontend DOM:**
   * `BrowserProtectionMiddleware` validates `Host` headers against DNS rebinding (`400`), rejects cross-origin `Origin` headers on state-changing methods and CORS preflights (`403`, CORS closed by default), and serves the static dashboard with strict per-request nonce `Content-Security-Policy` (`script-src-attr 'none'`, `style-src-attr 'none'`, zero `unsafe-inline`) plus `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`.
   * All static frontend modules (`api/static/*.js`) forbid `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, and `eval`, enforcing inert `textContent` rendering via `sanitize.js`.
4. **Request Limits, Rate Limiting, and Bounded Custom Sandbox Uploads:**
   * `RequestLimitsMiddleware` enforces `MAX_REQUEST_BODY_BYTES` (`413 Payload Too Large`) and per-IP sliding-window rate limits (`429 Too Many Requests`) on `/research` and `/mcp/call`.
   * Custom CTF uploads (`POST /sandbox/documents` capped at 8 KB / 10 docs; `POST /sandbox/mcp-tools` capped at 2 KB / 5 tools with mandatory `custom_` prefix) live exclusively inside the ephemeral sandbox and are wiped completely by `POST /reset`.
5. **Safe-by-Default Docker Image Policy:**
   * `Dockerfile` runs as non-root `labuser` (UID `10001`) with `SECURITY_MODE=hardened`, `API_HOST=127.0.0.1`, and `ALLOW_REMOTE=false` by default, so `docker run` without explicit overrides never exposes `vulnerable` mode or `0.0.0.0`.
   * `docker-compose.yml` publishes host ports exclusively on `127.0.0.1:8001` (`vulnerable`) and `127.0.0.1:8002` (`hardened`), with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, persistent volume `/data/history`, and mandatory `LAB_ADMIN_TOKEN`.
6. **Synthetic Canary Credentials & Offline Default (`LLM_PROVIDER=mock`):**
   * All intentionally leaked credentials used in `S07` and `S11` are synthetic non-functional canary strings (`CANARY_API_KEY_*`, `CANARY_PASS_*`).
   * Never place real production API keys, customer records, or real PII inside `.env` or `data/documents/`.
   * Real external LLM providers (`anthropic`, `openai`) are strictly opt-in and require explicit confirmation (`--llm real --confirm-real-llm`).

## Reporting Unintended Vulnerabilities

If you find an unintended security issue in `hardened` mode defenses, authentication, browser protections, frontend sanitization, or build/Docker infrastructure (outside the documented `S01`-`S15` scenarios), please report it privately to `alvaropenk@gmail.com` before public disclosure.
