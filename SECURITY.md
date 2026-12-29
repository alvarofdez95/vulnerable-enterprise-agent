# Security & Ethical Use Policy

## Educational & Authorized Testing Purpose Only

`vulnerable-enterprise-agent` is an intentionally vulnerable security laboratory designed for:

* Learning and demonstrating OWASP Agentic (`ASI01`-`ASI10`) and OWASP MCP (`MCP01`-`MCP10`) risks.
* Validating technical security controls aligned with EU AI Act, GDPR, and AESIA technical guidelines.
* Testing automated AI security scanners and red-teaming harnesses in controlled environments.

## Mandatory Safety Rules for Running This Lab

1. **Localhost Binding by Default (`127.0.0.1`) and Mandatory Remote Auth:**
   * The HTTP interface (`vuln-agent-api`), `Dockerfile`, and `docker-compose.yml` bind strictly to loopback (`127.0.0.1`) by default.
   * Never expose `SECURITY_MODE=vulnerable` on public interfaces or untrusted shared networks.
   * Binding outside loopback (`127.0.0.1`, `localhost`, `::1`) requires setting **both** `ALLOW_REMOTE=true` and `LAB_ADMIN_TOKEN`; otherwise the server refuses to start.
2. **Control-Plane Authentication and Browser Protections:**
   * When `LAB_ADMIN_TOKEN` (and optionally read-only `LAB_VIEWER_TOKEN`) is configured, control endpoints (`POST /profile`, `POST /reset`, `POST /hitl/approve`, `POST /scenarios/{id}/run`) require an `admin` Bearer token (`401`/`403` otherwise).
   * `BrowserProtectionMiddleware` validates `Host` headers against DNS rebinding (`400`), rejects cross-origin `Origin` headers on state-changing methods and CORS preflights (`403`, CORS closed by default), and serves the dashboard with a strict per-request nonce `Content-Security-Policy` (no `unsafe-inline`) plus `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`.
3. **Safe-by-Default Docker Image:**
   * `Dockerfile` runs as non-root `labuser` (UID `10001`) with `SECURITY_MODE=hardened`, `API_HOST=127.0.0.1`, and `ALLOW_REMOTE=false` by default, so `docker run` without explicit overrides never exposes `vulnerable` mode on `0.0.0.0`.
   * `docker-compose.yml` explicitly binds container interfaces while publishing host ports solely on `127.0.0.1:8001` and `127.0.0.1:8002`, with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and mandatory `LAB_ADMIN_TOKEN`.
4. **Synthetic Canary Credentials Only:**
   * All intentionally leaked credentials used in Scenario `S07` are synthetic non-functional canary strings (`CANARY_API_KEY_*`, `CANARY_PASS_*`).
   * Never place real production API keys, customer records, or real PII inside `.env` or `data/documents/`.
5. **Ephemeral Sandboxes:**
   * All destructive exploits (SQL injection, unapproved deletes, GDPR erasure checks) execute against isolated in-memory or ephemeral sandbox instances.

## Reporting Unintended Vulnerabilities

If you find an unintended security issue in `hardened` mode defenses, authentication, browser protections, or build infrastructure (outside the documented `S01`-`S10` scenarios), please report it privately to `alvaropenk@gmail.com` before public disclosure.
