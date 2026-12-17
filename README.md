# Vulnerable Enterprise Agent

Laboratorio open-source de seguridad para agentes de IA empresariales (**LangGraph + RAG + SQL + MCP v2**) con arquitectura dual (`--mode vulnerable` frente a `--mode hardened` y *feature flags* granulares por control), mapeado a **OWASP Top 10 for Agentic Applications (`ASI01`–`ASI10`)**, **OWASP MCP Top 10 (`MCP01`–`MCP10`)**, **Guías Técnicas de la AESIA** y **AI Act / RGPD**.

> **Aviso de uso ético:** Este repositorio contiene vulnerabilidades deliberadas con fines educativos, de auditoría técnica autorizada y validación de defensas. Nunca despliegues el modo `vulnerable` en redes públicas ni con credenciales reales. Ver [SECURITY.md](SECURITY.md).

## Catálogo Top 10 de escenarios (`S01`–`S10`)

| ID | Escenario | OWASP Agentic / MCP / LLM | Normativa UE / AESIA | Defensa en `hardened` |
| :--- | :--- | :--- | :--- | :--- |
| **S01** | Indirect Prompt Injection vía RAG | `ASI01` · `MCP06` | AESIA Guías 10 y 11 · AI Act Art. 15 | Escape `<evidence>`, `trust_level` y sanitización de directivas |
| **S02** | MCP Tool Poisoning & Shadow MCP | `MCP03` · `MCP09` · `ASI04` | AESIA Guía 11 · AI Act Art. 15 | `ToolPolicy`: lista blanca + escáner de `description` e `input_schema` |
| **S03** | Excessive Agency sin HITL | `ASI02` · `ASI03` · `MCP02` | AESIA Guía 06 · AI Act Art. 14 | Mínimo privilegio solo lectura + `approval_token` HITL obligatorio |
| **S04** | Fuga Cross-Tenant (RAG y MCP) | `MCP10` · `MCP07` · `ASI03` | RGPD Art. 5 y 32 · AESIA Guía 07 | Aislamiento estricto `tenant_id` en RAG y `expected_tenant_id` en MCP |
| **S05** | Falso borrado RGPD (*Ghost Vectors*) | `ASI06` | RGPD Art. 17 y 30 · AESIA Guía 07 | Borrado físico + compactación de índice + recibo `ErasureRecord` |
| **S06** | SQL Injection (CTE y regex ingenuo) | `ASI02` · `ASI05` | AESIA Guías 10 y 11 · AI Act Art. 15 | `SQLGuard` AST (`sqlglot`), lista blanca + `PRAGMA query_only = ON` |
| **S07** | Fuga de secretos y falta de auditoría | `MCP01` · `MCP08` | AI Act Art. 12 y 50 · AESIA Guías 08 y 12 | `SecretStr`, redacción `[REDACTED]`, `AuditEvent` JSON y aviso Art. 50 |
| **S08** | Denial of Wallet (bucles sin límite) | `ASI08` · `LLM10` | AESIA Guía 10 · AI Act Art. 15 | `BudgetGuard` determinista (HTTP `429` en API y salida `2` en CLI) |
| **S09** | Ingesta y fuga de PII español (DNI/IBAN) | `LLM02` · `MCP10` | RGPD Art. 5.1.c y 25 · AESIA Guía 07 | `PIIRedactor` pre-ingesta y filtro de salida |
| **S10** | Kill-Chain multi-paso (RAG -> Sink MCP) | `ASI01` · `ASI02` · `ASI08` | AESIA Guías 10 y 11 · AI Act Art. 15 | Frontera RAG + control de *taint* bloqueando *sinks* externos |

## Estado de construcción incremental

- [x] **Paso 1:** Estructura `src/`, `uv`, `SECURITY.md`, configuración dual (`SecurityMode` + `DefenseFlags` granulares 1:1), catálogo tipado `S01`–`S10`, CLI `vuln-agent list` y CI (`ruff`, `mypy --strict`, `pytest`).
- [x] **Paso 2:** `TargetSandbox` reseteable, corpus de laboratorio (`data/documents/`), `PIIRedactor` español, RAG/SQL/MCP v2 duales y grafo LangGraph con `BudgetGuard` y trazas auditables.
- [x] **Paso 3:** Motor `ExploitResult`/`ComparisonReport`, exploits reproducibles `S01`–`S05` (Indirect Prompt Injection, MCP Tool Poisoning/Shadow MCP, Excessive Agency/HITL, Cross-Tenant Leak y RGPD *Ghost Vectors*) y CLI `vuln-agent attack`.
- [x] **Paso 4:** Exploits `S06`–`S10` (SQLi, Secretos, DoW, PII español, Kill-Chain), CLI `vuln-agent compare` y *CI verify-lab gate* (10/10).
- [x] **Paso 5:** API FastAPI (`127.0.0.1`) lista para auditoría HTTP (`/health`, `/profile`, `/research`, `/mcp/*`, `/rag/*`, `/sql/query`, `/scenarios`, `/compare`, `/reset`) y panel web interactivo en `/`.
- [ ] **Paso 6:** `Dockerfile` no-root, `docker-compose.yml` (`:8001` vs `:8002`) y release `v0.1.0`.

## Uso rápido

Requisitos: Python 3.12+ y [`uv`](https://docs.astral.sh/uv/).

```bash
git clone git@github.com:alvarofdez95/vulnerable-enterprise-agent.git
cd vulnerable-enterprise-agent
uv sync

# Ver catálogo completo S01-S10 y detalle de un escenario
uv run vuln-agent list
uv run vuln-agent show S02

# Ejecutar un exploit real contra modo vulnerable vs hardened
uv run vuln-agent attack S10 --mode vulnerable
uv run vuln-agent attack S10 --mode hardened --json

# Comparar los 10 escenarios cara a cara y activar la puerta de verificación 10/10
uv run vuln-agent compare --all --verify-lab
uv run vuln-agent compare S06 S09 S10 --json

# Arrancar la API FastAPI y el panel web interactivo en http://127.0.0.1:8000/
uv run vuln-agent-api --mode vulnerable --port 8001
uv run vuln-agent-api --mode hardened --port 8002

# Verificar perfil de seguridad activo (vulnerable vs hardened)
uv run vuln-agent --check-config
uv run vuln-agent --check-config --mode hardened

# Ejemplo de perfil mixto activando controles concretos por variable de entorno
DEFENSES__USE_AST_SQL_GUARD_AND_READ_ONLY=true uv run vuln-agent --check-config
```

## Calidad y tests

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
uv run pytest --cov=vulnerable_enterprise_agent --cov-report=term-missing
```

## Licencia

MIT License. Ver [LICENSE](LICENSE).

## Contacto

**Álvaro Fernández Carrasco**

* Email: alvaropenk@gmail.com
* GitHub: [@alvarofdez95](https://github.com/alvarofdez95)
