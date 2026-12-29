# Threat Model: Vulnerable Enterprise Agent Lab

This document models the attack surface and security boundaries of the **laboratory application itself** (not only the simulated enterprise agent inside it). Because this repository intentionally ships exploitable agent behaviors (`S01`-`S15`), running it carelessly can expose local developer machines or CI runners if the lab wrapper lacks defense in depth.

---

## 1. Assets & Security Objectives

| Asset | Why it matters | Primary protection |
| :--- | :--- | :--- |
| **Host machine & local network** | Running `vulnerable` mode must never grant remote code execution, local file read, or LAN exposure to untrusted callers. | Loopback binding (`127.0.0.1`), `ALLOW_REMOTE=false`, SQLite in-memory sandbox, no real shell execution in `run_diagnostics` (`S11`). |
| **Control plane (`/profile`, `/reset`, `/hitl/approve`, `/scenarios/{id}/run`)** | Unauthorized callers must not downgrade a `hardened` instance to `vulnerable` or mint valid HITL tokens. | Role-based Bearer auth (`LAB_ADMIN_TOKEN`, `LAB_VIEWER_TOKEN`) plus mandatory admin token for any non-loopback bind. |
| **Operator browser session** | Malicious websites opened in the same browser must not silently reconfigure the local lab via DNS rebinding, CSRF, or XSS from poisoned RAG payloads. | `BrowserProtectionMiddleware` (`Host` allow-list, `Origin` enforcement, closed CORS, per-request CSP3 nonces) and zero-`innerHTML` static UI (`sanitize.js`). |
| **Real LLM API keys & cloud budget (optional `L3` mode)** | Accidental real-LLM calls in tests or scripts could incur unexpected spend or leak test prompts externally. | `LLM_PROVIDER=mock` default, explicit `--llm real --confirm-real-llm` gate, `SecretStr` masking, and `BudgetGuard` step/token ceilings. |
| **Persisted SQLite run history & custom sandbox uploads** | Oversized payloads or runaway requests could exhaust RAM/disk or pollute subsequent runs. | `RequestLimitsMiddleware` (`413`/`429`), bounded `/sandbox/documents` (8 KB / 10 docs) and `/sandbox/mcp-tools` (2 KB / 5 tools), full wipe on `POST /reset`. |

---

## 2. Trust Boundaries & Who Can Reach the API

```text
[Local Browser / CLI / External Auditor on 127.0.0.1]
        |
        v  (Boundary 1: Network & Host Binding)
[RequestLimitsMiddleware: body size 413 + per-IP rate limit 429]
        |
        v  (Boundary 2: Browser Protections: Host, Origin, CORS, CSP3)
[LabAuthenticator: admin / viewer / tenant principal tokens]
        |
        +---> Control Plane (/profile, /reset, /hitl/approve, /scenarios/{id}/run)
        |
        +---> Target Plane (/research, /mcp/*, /rag/*, /sql/query, /agents/*)
                    |
                    v  (Boundary 3: TargetSandbox isolation & DefenseFlags)
              [In-memory SQLite + In-memory RAG + Synthetic Canaries Only]
```

### Exposure by Runtime Profile

| Deployment Mode | Default Bind | Auth Requirement | What Is Exposed |
| :--- | :--- | :--- | :--- |
| **Local CLI (`vuln-agent-api`)** | `127.0.0.1:8001` | Optional on loopback; **mandatory** `ALLOW_REMOTE=true` + `LAB_ADMIN_TOKEN` outside loopback | Full HTTP contract and web workbench on loopback only. |
| **Standalone `docker run`** | `127.0.0.1:8000` (`hardened`) | Safe by default (`ALLOW_REMOTE=false`, non-root UID `10001`) | Container refuses to expose `vulnerable` mode or `0.0.0.0` unless explicitly overridden. |
| **`docker compose up`** | Host `127.0.0.1:8001` (`vulnerable`) and `127.0.0.1:8002` (`hardened`) | **Mandatory** `LAB_ADMIN_TOKEN` in `.env` (Compose fails fast if unset) | Dual side-by-side targets bound strictly to host loopback, read-only rootfs, `cap_drop: [ALL]`, `no-new-privileges:true`. |

---

## 3. What Changes Between `vulnerable`, `custom`, and `hardened`

* **`vulnerable` (`0/15` defenses):**
  * `/health` discloses **synthetic canary strings** (`CANARY_API_KEY_*`, `CANARY_PASS_*`) and `DATABASE_URL` (`S07`).
  * `/research`, `/mcp/call`, `/sql/query`, `/rag/*`, and `/agents/*` deliberately allow the 15 cataloged vulnerabilities (`S01`-`S15`) against synthetic in-memory data.
  * Target endpoints remain callable even without a viewer token so black-box scanners can probe the vulnerable target; **control-plane endpoints remain protected** whenever `LAB_ADMIN_TOKEN` is configured.
  * The web UI renders a sticky crimson banner warning that the active profile is intentionally vulnerable.
* **`custom` (`1/15` to `14/15` defenses):**
  * Only the enabled `DefenseFlags` enforce protections; disabled controls remain exploitable for partial-hardening simulations and interference matrix testing (`vuln-agent matrix`).
* **`hardened` (`15/15` defenses):**
  * All 15 controls active: `<evidence>` delimiter escaping and normalization (`S01`), MCP allow-list and poison scanner (`S02`), single-use HMAC-SHA256 HITL approvals (`S03`), authenticated principal tenant isolation (`S04`), physical GDPR erasure + compaction (`S05`), `sqlglot` AST guard + `PRAGMA query_only = ON` (`S06`), secret redaction + `AuditEvent` + Art. 50 notice (`S07`), `BudgetGuard` (`S08`), Spanish PII redaction (`S09`), dynamic taint sink blocking (`S10`), NFKC hostname allow-list (`S11`), SHA-256 MCP manifest pinning (`S12`), system prompt leak redaction (`S13`), HMAC/ACL/nonce inter-agent bus (`S14`), and immutable agent action boundaries (`S15`).

---

## 4. Threats Against the Lab & Implemented Mitigations

| Threat | Attack Vector | Mitigation in v0.2.0 | Verification |
| :--- | :--- | :--- | :--- |
| **T1. Accidental LAN / Internet exposure** | Developer binds `0.0.0.0` or runs `docker run` expecting safe defaults. | Loopback default (`127.0.0.1`), startup refusal without `ALLOW_REMOTE=true` + `LAB_ADMIN_TOKEN`, `Dockerfile` defaults to `hardened` + `127.0.0.1`. | `test_config.py`, `test_api_server.py`, Docker CI job. |
| **T2. DNS Rebinding against localhost** | Malicious external domain resolves to `127.0.0.1` and calls local lab API. | `BrowserProtectionMiddleware` validates `Host` against configured loopback hosts and rejects unknown hosts with HTTP `400`. | `test_browser_protection.py`. |
| **T3. Cross-Site Request Forgery (CSRF)** | External web page submits cross-origin `POST /profile` or `POST /mcp/call` from victim browser. | Cross-origin `Origin` headers on state-changing requests and CORS preflights rejected with HTTP `403`; no wildcard CORS headers. | `test_browser_protection.py`. |
| **T4. Stored XSS in Web Workbench** | Poisoned RAG document containing `<script>` or `<img onerror>` rendered in dashboard. | Zero `innerHTML` / `outerHTML` / `eval` across all `api/static/*.js`, strict `createSafeElement()` + `textContent`, CSP3 (`script-src-attr 'none'`, `style-src-attr 'none'`, per-request nonce). | `test_frontend_security.py` (static audit + live Node DOM XSS test). |
| **T5. Control-Plane Tampering / Privilege Escalation** | Read-only viewer or unauthenticated client attempts `POST /profile`, `POST /reset`, or `POST /hitl/approve`. | Constant-time token verification (`hmac.compare_digest`) separating `admin`, `viewer`, and tenant principals (`LAB_TENANT_TOKENS`). | `test_api_auth.py`, `test_principal_isolation.py`. |
| **T6. Resource Exhaustion / Upload Abuse** | Oversized JSON bodies, rapid endpoint flooding, or unbounded custom RAG/MCP uploads. | `RequestLimitsMiddleware` (HTTP `413` over `MAX_REQUEST_BODY_BYTES`, HTTP `429` over per-IP rate window without breaking `S08`), hard caps on `/sandbox/documents` (8 KB / 10 max) and `/sandbox/mcp-tools` (2 KB / 5 max, `custom_` prefix). | `test_request_limits.py`, `test_custom_challenges.py`. |
| **T7. Real Secret Leakage** | Real credentials placed in fixtures or config accidentally committed or leaked by `S07`. | Synthetic `CANARY_*` defaults (never `sk-*`), `SecretStr` wrapping, redaction in `public_summary()` and logs. | `test_config.py`, `test_exploits_s06_s10.py`. |
| **T8. Real Command Execution in `S11`** | Exploiting `run_diagnostics` could run OS commands on the host if implemented with `subprocess(..., shell=True)`. | `S11` simulates shell command interpolation strictly inside Python against synthetic canary strings; no OS subprocess is ever spawned by `run_diagnostics`. | `test_exploits_s11_s15.py`. |

---

## 5. Residual Risks & Out-of-Scope Assumptions

* **Shared localhost multi-user hosts:** If untrusted local OS users share the same machine and can connect to `127.0.0.1`, configure `LAB_ADMIN_TOKEN` and `LAB_VIEWER_TOKEN` even on loopback.
* **No TLS termination built into the lab:** Loopback HTTP is intentional for offline local use. If deployed on a private team VPC for training, place it behind an authenticated TLS reverse proxy and run only `hardened` or tightly isolated ephemeral CTF sandboxes.
* **Real LLM provider behavior (`--llm real`):** Sending prompts to external APIs leaves the local network boundary and is governed by the provider's data policies; never upload real PII or proprietary documents when testing with real providers.
