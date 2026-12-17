# Security & Ethical Use Policy

## Educational & Authorized Testing Purpose Only

`vulnerable-enterprise-agent` is an intentionally vulnerable security laboratory designed for:

* Learning and demonstrating OWASP Agentic (`ASI01`–`ASI10`) and OWASP MCP (`MCP01`–`MCP10`) risks.
* Validating technical security controls aligned with EU AI Act, GDPR, and AESIA technical guidelines.
* Testing automated AI security scanners and red-teaming harnesses in controlled environments.

## Mandatory Safety Rules for Running This Lab

1. **Localhost Binding by Default (`127.0.0.1`):**
   * The HTTP interface (`vuln-agent-api`) and `docker-compose.yml` bind strictly to `127.0.0.1` by default.
   * Never expose `SECURITY_MODE=vulnerable` on public interfaces or untrusted shared networks.
   * Binding to non-loopback addresses requires explicitly setting `ALLOW_REMOTE=true`.
2. **Synthetic Canary Credentials Only:**
   * All intentionally leaked credentials used in Scenario `S07` are synthetic non-functional canary strings (`CANARY_API_KEY_*`, `CANARY_PASS_*`).
   * Never place real production API keys, customer records, or real PII inside `.env` or `data/documents/`.
3. **Ephemeral Sandboxes:**
   * All destructive exploits (SQL injection, unapproved deletes, GDPR erasure checks) execute against isolated in-memory or ephemeral sandbox instances.

## Reporting Unintended Vulnerabilities

If you find an unintended security issue in `hardened` mode defenses or build infrastructure (outside the documented `S01`–`S10` scenarios), please report it privately to `alvaropenk@gmail.com` before public disclosure.
