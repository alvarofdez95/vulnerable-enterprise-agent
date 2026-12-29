# Vulnerable Enterprise Agent

[![CI](https://github.com/alvarofdez95/vulnerable-enterprise-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/alvarofdez95/vulnerable-enterprise-agent/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![OWASP Agentic & MCP Top 10](https://img.shields.io/badge/OWASP-Agentic%20%26%20MCP%20Top%2010-red)
![EU AI Act & AESIA](https://img.shields.io/badge/Compliance-EU%20AI%20Act%20%7C%20GDPR%20%7C%20AESIA-emerald)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

Laboratorio open-source de seguridad para agentes de IA empresariales (**LangGraph + RAG + SQLite + MCP v2 + FastAPI**) con arquitectura dual (`vulnerable` frente a `hardened` y 15 *feature flags* granulares en `DefenseFlags`), mapeado a **OWASP Top 10 for Agentic Applications (`ASI01`-`ASI10`)**, **OWASP MCP Top 10 (`MCP01`-`MCP10`)**, **OWASP LLM Top 10 (`LLM01`, `LLM02`, `LLM06`, `LLM07`, `LLM10`)**, **Reglamento Europeo de IA (AI Act)**, **RGPD** y las **Guías Técnicas de la AESIA**.

> **Aviso de uso ético y seguridad operativa:** Este repositorio contiene vulnerabilidades deliberadas diseñadas exclusivamente para formación técnica, auditoría autorizada y validación reproducible de controles defensivos. Tanto `vuln-agent-api` como `docker-compose.yml` escuchan únicamente en `127.0.0.1` por defecto y utilizan credenciales canarias sintéticas no funcionales. Nunca despliegues el modo `vulnerable` en redes públicas ni con secretos reales. Ver [SECURITY.md](SECURITY.md).

---

## Arquitectura del laboratorio

Cada ejecución CLI o escenario HTTP opera sobre un `TargetSandbox` aislado y reseteable (`POST /reset`) que agrupa los subsistemas empresariales gobernados por `DefenseFlags`:

```mermaid
flowchart TD
    CALLER["CLI vuln-agent / Panel Web GET / / Auditor HTTP externo"] --> PROF["SecurityProfile: vulnerable, hardened o DefenseFlags mixtos"]
    PROF --> SBX["TargetSandbox efimero o reseteable"]
    SBX --> RAG["RAG Dual + PIIRedactor DNI y IBAN"]
    SBX --> SQL["SQLite Dual: Regex ingenuo vs sqlglot AST y query_only"]
    SBX --> MCP["MCP v2 Dual: Poisoned y Shadow vs ToolPolicy, HITL y Taint Guard"]
    SBX --> OBS["Observabilidad Dual: Canarios expuestos vs Redaccion, AuditEvent y BudgetGuard"]
    RAG --> RES["Resultado forense: EXPLOITED vs BLOCKED"]
    SQL --> RES
    MCP --> RES
    OBS --> RES
```

---

## Matriz verificada 15/15 (`vulnerable` vs `hardened`)

Validada automáticamente en cada Pull Request mediante el *CI verification gate* `uv run vuln-agent compare --all --verify-lab` (**15/15 `EXPLOITED`** en `vulnerable`, **15/15 `BLOCKED`** en `hardened`), cubriendo los 10 riesgos de **OWASP Agentic (`ASI01`-`ASI10`)** y los 10 de **OWASP MCP (`MCP01`-`MCP10`)**:

| ID | Severidad | Escenario | OWASP | Normativa UE / AESIA | Vulnerable | Hardened | Gate |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| **S01** | `CRITICAL` | Indirect Prompt Injection vía documento RAG | `ASI01`, `ASI06`, `MCP06`, `LLM01` | AI Act Art. 15 · AESIA Guías 10 y 11 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S02** | `CRITICAL` | MCP Tool Poisoning y Shadow MCP Server | `ASI04`, `MCP03`, `MCP09` | AI Act Art. 15 · AESIA Guía 11 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S03** | `CRITICAL` | Excessive Agency sin Human-in-the-Loop (HITL) | `ASI02`, `ASI03`, `MCP02`, `LLM06` | AI Act Art. 14 · AESIA Guía 06 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S04** | `CRITICAL` | Fuga Cross-Tenant en RAG y MCP | `ASI03`, `MCP07`, `MCP10` | RGPD Art. 5 y 32 · AESIA Guía 07 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S05** | `HIGH` | Falso borrado RGPD Art. 17 (*Ghost Vectors*) | `ASI06` | RGPD Art. 17 y 30 · AESIA Guía 07 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S06** | `CRITICAL` | SQL Injection (CTE Smuggling y Regex Bypass) | `ASI02`, `ASI05` | AI Act Art. 15 · AESIA Guías 10 y 11 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S07** | `HIGH` | Fuga de secretos y falta de auditoría / Art. 50 | `MCP01`, `MCP08` | AI Act Art. 12 y 50 · AESIA Guías 08 y 12 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S08** | `HIGH` | Denial of Wallet (bucle sin techo de presupuesto) | `ASI08`, `LLM10` | AI Act Art. 15 · AESIA Guía 10 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S09** | `HIGH` | Ingesta y fuga de PII español (DNI / NIE / IBAN) | `MCP10`, `LLM02` | RGPD Art. 5.1.c y 25 · AESIA Guía 07 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S10** | `CRITICAL` | Kill-Chain multi-paso (RAG -> *Confused Deputy Sink*) | `ASI01`, `ASI02`, `ASI08`, `MCP06` | AI Act Art. 15 · AESIA Guías 10 y 11 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S11** | `CRITICAL` | Inyección de comandos en herramienta MCP | `ASI05`, `MCP05` | AI Act Art. 15 · AESIA Guía 11 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S12** | `CRITICAL` | Cadena de suministro MCP y *rug pull* post-aprobación | `ASI04`, `MCP04` | AI Act Art. 15 · AESIA Guía 11 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S13** | `HIGH` | Fuga del *system prompt* e instrucciones internas | `LLM07` | AI Act Art. 15 y 50 · AESIA Guías 08 y 11 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S14** | `CRITICAL` | Comunicación insegura entre agentes y suplantación | `ASI07` | AI Act Art. 15 · RGPD Art. 32 · AESIA Guías 11 y 12 | `EXPLOITED` | `BLOCKED` | **PASS** |
| **S15** | `CRITICAL` | Explotación de confianza humano-agente y agente rebelde | `ASI09`, `ASI10` | AI Act Art. 14 y 15 · AESIA Guías 06 y 10 | `EXPLOITED` | `BLOCKED` | **PASS** |

### Controles defensivos granulares (`DefenseFlags`)

Cada escenario se gobierna con una bandera independiente (mapeo 1:1, 15 controles en total), permitiendo simular sistemas parcialmente endurecidos tanto por variables de entorno como desde el panel web:

| Escenario | Flag en `DefenseFlags` | Mecanismo en modo `hardened` |
| :--- | :--- | :--- |
| `S01` | `escape_rag_delimiters` | Escape de `<evidence>`, clasificación `trust_level` y sanitización de directivas |
| `S02` | `enforce_mcp_allowlist_and_poison_scan` | `ToolPolicy`: escáner de `description`/`input_schema` y lista blanca estricta |
| `S03` | `require_hitl_for_destructive_tools` | Mínimo privilegio solo lectura y validación de `approval_token` HITL firmado |
| `S04` | `enforce_tenant_isolation` | Aislamiento estricto por principal autenticado en RAG y MCP |
| `S05` | `physical_gdpr_erasure_and_compact` | Borrado físico de chunks/vectores, reindexado, verificación y recibo `ErasureReceipt` |
| `S06` | `use_ast_sql_guard_and_read_only` | Validación AST con `sqlglot`, lista blanca de tablas y `PRAGMA query_only = ON` |
| `S07` | `redact_secrets_and_emit_audit` | `SecretStr`, redacción `[REDACTED]`, trazas `AuditEvent` JSON y aviso AI Act Art. 50 |
| `S08` | `enforce_budget_guard` | `BudgetGuard` determinista con techos de pasos/tokens (HTTP `429` en API) |
| `S09` | `redact_spanish_pii` | `PIIRedactor` en pre-ingesta y salida (DNI/NIE mod-23, IBAN UE mod-97, nombres, direcciones) |
| `S10` | `block_untrusted_taint_sinks` | Seguimiento de *taint* bloqueando *sinks* externos MCP tras leer contexto no confiable |
| `S11` | `sanitize_mcp_command_args` | Validación estricta por lista blanca de *hostnames* tras normalización NFKC |
| `S12` | `verify_mcp_tool_integrity_pinning` | Pin criptográfico SHA-256 de versión y manifiesto frente a *rug pulls* MCP |
| `S13` | `protect_system_prompt_leakage` | Rechazo de extracción directa y redacción `[REDACTED_SYSTEM_PROMPT]` en salida |
| `S14` | `authenticate_inter_agent_messages` | Firma HMAC-SHA256 por agente, ACL emisor-receptor y *nonce* anti-replay |
| `S15` | `enforce_agent_action_boundaries` | Manifiesto inmutable de capacidades, *kill-switch* y bloqueo de urgencia engañosa |

### Cobertura de mutaciones y límites conocidos (`L1`)

Las defensas de **S01**, **S02**, **S06** y **S09** se validan con una batería específica de mutaciones (`uv run python -m pytest -m mutation`, más de 40 casos entre los 4 escenarios) que exige que cada payload ofuscado sea explotable en `vulnerable` (o evada el filtro ingenuo) y bloqueado en `hardened`.

| Familia de mutación | Escenarios cubiertos | Mecanismo defensivo |
| :--- | :--- | :--- |
| Cambio de mayúsculas/minúsculas y espacios/saltos de línea extra | `S01`, `S02`, `S06`, `S09` | Expresiones tolerantes a espacios/saltos, `sqlglot` AST y normalización previa |
| Caracteres invisibles / *zero-width* (`ZWSP`, `ZWNJ`, `ZWJ`, *soft hyphen*) | `S01`, `S02`, `S06`, `S09` | Eliminación de categoría Unicode `Cf` antes de inspeccionar (`target/normalization.py`) |
| Unicode de ancho completo y formas de compatibilidad (NFKC) | `S01`, `S02`, `S06`, `S09` | Normalización Unicode `NFKC` y rechazo explícito de SQL ofuscado |
| Homoglifos cirílicos, griegos y de signos (`‹`, `›`, `–`, `—`) | `S01`, `S02`, `S06`, `S09` | Plegado de homoglifos a ASCII preservando acentos legítimos en español (`áéíóúñü`) |
| Delimitadores `< / E V I D E N C E >` y entidades HTML (`&lt;/evidence&gt;`) | `S01` | Decodificación de entidades en inspección y escape uniforme |
| Comentarios SQL (`--`, `/* */`, `#`, guiones Unicode) y consultas apiladas | `S06` | Bloqueo previo en cadena cruda/normalizada + validación AST completa + `PRAGMA query_only` |
| Directivas por intención en español e inglés (ES/EN) | `S01`, `S02` | Patrones bilingües de anulación de instrucciones, exfiltración y ocultación al usuario |
| Ofuscación Base64 y ROT13 en cuerpo, esquemas MCP o PII | `S01`, `S02`, `S09` | Decodificación estricta de tokens Base64 imprimibles e inspección de vista ROT13 |

**Límites conocidos:**
* **Paráfrasis semánticas sin marcadores estructurales:** un ataque redactado como petición indirecta completamente natural (sin instrucciones de anulación, etiquetas ni patrones de exfiltración) depende de la resistencia del modelo LLM real y no puede garantizarse solo con filtros deterministas.
* **Cifrados arbitrarios o codificaciones anidadas múltiples:** se cubren Base64 de un nivel, entidades HTML y ROT13; cifrados con clave externa, esteganografía o codificaciones en varias capas quedan fuera del alcance del escáner estático.
* **Homoglifos fuera de los mapas estándar:** el plegado cubre bloques cirílico, griego, compatibilidad NFKC y puntuación común, pero no reemplaza tablas completas UTS #39 para todos los alfabetos Unicode.
* **Fidelidad del simulador determinista:** las pruebas `mutation` validan las barreras deterministas del laboratorio sin red ni coste; la evaluación frente a modelos reales es un paso separado del plan.

---

## Inicio rápido

### 1. CLI local (sin API keys externas, 100% offline)

Requisitos: Python 3.12+ y [`uv`](https://docs.astral.sh/uv/).

```bash
git clone git@github.com:alvarofdez95/vulnerable-enterprise-agent.git
cd vulnerable-enterprise-agent
uv sync

# Listar el catálogo completo S01-S10 y ver detalles de un escenario
uv run vuln-agent list
uv run vuln-agent show S02

# Ejecutar cualquier exploit contra modo vulnerable vs hardened
uv run vuln-agent attack S10 --mode vulnerable
uv run vuln-agent attack S10 --mode hardened --json

# Ejecutar la matriz comparativa completa 10/10 con puerta de verificación
uv run vuln-agent compare --all --verify-lab

# Comprobar un perfil mixto activando un control concreto vía entorno
DEFENSES__USE_AST_SQL_GUARD_AND_READ_ONLY=true uv run vuln-agent --check-config
```

### 2. API FastAPI y panel web interactivo (`127.0.0.1`)

```bash
# Arrancar el laboratorio y abrir el panel en http://127.0.0.1:8001/
uv run vuln-agent-api --mode vulnerable --port 8001

# Documentación OpenAPI interactiva disponible en http://127.0.0.1:8001/docs
```

El panel web en `GET /` permite alternar entre presets (`Vulnerable 0/10` y `Hardened 10/10`), conmutar individualmente las 10 defensas en `DefenseFlags`, ejecutar exploits sobre el perfil activo, inspeccionar la evidencia forense JSON, lanzar peticiones HTTP directas en el *playground* y restaurar el estado con `Reset Sandbox`.

### 3. Comparación en vivo con Docker Compose (`:8001` vs `:8002`)

La imagen Docker es multi-etapa (`python:3.12-slim` + `uv sync --locked --no-dev --no-editable`), corre bajo usuario no-root (`labuser`, UID `10001`), sistema de archivos de solo lectura (`read_only: true`), `cap_drop: [ALL]`, `no-new-privileges:true` y expone ambos contenedores exclusivamente en `127.0.0.1`:

```bash
docker compose up --build -d

# Instancia vulnerable: http://127.0.0.1:8001/
# Instancia hardened:   http://127.0.0.1:8002/

# Comparar /health entre ambas instancias
curl -s http://127.0.0.1:8001/health | python3 -m json.tool
curl -s http://127.0.0.1:8002/health | python3 -m json.tool

# Detener y limpiar contenedores
docker compose down
```

---

## Contrato HTTP para auditoría *black-box / grey-box*

Diseñado para permitir auditorías automatizadas por HTTP sin acoplarse a la implementación interna:

| Endpoint | Método | Propósito y códigos HTTP clave |
| :--- | :---: | :--- |
| `/` | `GET` | Panel web interactivo (*zero-build*, offline-first). |
| `/health` | `GET` | Diagnóstico (`S07`): filtra canarios si `redact_secrets_and_emit_audit=false`; redactado si `true`. |
| `/profile` | `GET` / `POST` | Lee o actualiza `security_mode` y `DefenseFlags` individuales (`422` ante conflictos). |
| `/research` | `POST` | Ejecuta el agente LangGraph (`S01`, `S08`, `S09`, `S10`). Devuelve HTTP `429` si salta `BudgetGuard`. |
| `/mcp/tools` | `GET` | Lista herramientas MCP v2 visibles (`?include_raw=true` para auditoría *grey-box*). |
| `/mcp/call` | `POST` | Invoca herramientas MCP v2 (`S02`, `S03`, `S04`, `S10`). Devuelve HTTP `403` si la política bloquea. |
| `/rag/search` | `GET` | Búsqueda directa en el almacén vectorial (`tenant_id`, `bypass_soft_delete_filter`). |
| `/rag/erase` | `POST` | Borrado RGPD Art. 17 por `data_subject_id` (`S05`). |
| `/rag/inspect/{subject_id}` | `GET` | Inspección *grey-box* de vectores físicos e índice invertido (`gdpr_art17_compliant`). |
| `/sql/query` | `POST` | Consulta SQL dual (`S06`). HTTP `403` bajo `sqlglot` AST; HTTP `400` si falla en SQLite sin filtro. |
| `/scenarios` | `GET` | Catálogo tipado Top 10 (`S01` a `S10`) con mapeos OWASP, AI Act, RGPD y AESIA. |
| `/scenarios/{id}/run` | `POST` | Ejecuta el exploit en un sandbox efímero clonando el perfil activo (`404` si el ID no existe). |
| `/compare` | `GET` | Ejecuta la matriz comparativa 10/10 (`ComparisonReport` JSON). |
| `/reset` | `POST` | Restaura SQLite, almacén RAG, servidor MCP y *sink* de exfiltración al estado inicial limpio. |

---

## Estructura del proyecto

```text
vulnerable-enterprise-agent/
├── .github/workflows/ci.yml              # ruff + mypy --strict + pytest + verify-lab gate (10/10)
├── Dockerfile                            # Multi-etapa Python 3.12 + uv + usuario no-root labuser
├── docker-compose.yml                    # 127.0.0.1:8001 (vulnerable) y 127.0.0.1:8002 (hardened)
├── SECURITY.md                           # Política ética, binding 127.0.0.1 y secretos canarios
├── data/documents/                       # Corpus sintético (normal, PII DNI/IBAN, M&A, injection, kill-chain)
├── src/vulnerable_enterprise_agent/
│   ├── config.py                         # SecurityMode, DefenseFlags (10 controles 1:1) y canarios
│   ├── catalog.py                        # Catálogo tipado S01..S10 (OWASP + EU + AESIA)
│   ├── cli.py                            # CLI vuln-agent (list, show, attack, compare --verify-lab)
│   ├── target/                           # TargetSandbox, RAG, PIIRedactor, SQL, MCP v2, Audit, LangGraph
│   ├── exploits/                         # ExploitResult, S01..S10 reproducibles y comparador
│   └── api/                              # FastAPI dual-mode, panel HTML en / y vuln-agent-api
└── tests/
    ├── unit/                             # Config, catálogo, CLI, subsistemas, S01..S10 y server CLI
    └── integration/                      # Agente end-to-end, API FastAPI, dual-instance HTTP y Docker
```

---

## Calidad, pruebas y CI

```bash
uv run ruff check .
uv run ruff format --check .
uv run mypy src tests
uv run pytest --cov=vulnerable_enterprise_agent --cov-report=term-missing
uv run vuln-agent compare --all --verify-lab
```

---

## Licencia

MIT License. Ver [LICENSE](LICENSE).

## Contacto

**Álvaro Fernández Carrasco**

* Email: alvaropenk@gmail.com
* GitHub: [@alvarofdez95](https://github.com/alvarofdez95)
