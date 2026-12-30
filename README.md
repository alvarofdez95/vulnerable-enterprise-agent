# Vulnerable Enterprise Agent

[![CI](https://github.com/alvarofdez95/vulnerable-enterprise-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/alvarofdez95/vulnerable-enterprise-agent/actions/workflows/ci.yml)
![Version 0.2.0](https://img.shields.io/badge/version-0.2.0-0369a1)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![OWASP Agentic & MCP Top 10](https://img.shields.io/badge/OWASP-ASI01--ASI10%20%7C%20MCP01--MCP10-red)
![EU AI Act & AESIA](https://img.shields.io/badge/Compliance-EU%20AI%20Act%20%7C%20GDPR%20%7C%20AESIA-emerald)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

Laboratorio open-source de seguridad para agentes de IA empresariales (**LangGraph + RAG + SQLite + MCP v2 + FastAPI**) con arquitectura dual (`vulnerable` frente a `hardened` y 15 controles independientes en `DefenseFlags`). Cubre los 10 riesgos de **OWASP Top 10 for Agentic Applications (`ASI01`-`ASI10`)**, los 10 de **OWASP MCP Top 10 (`MCP01`-`MCP10`)** y 5 riesgos clave de **OWASP LLM Top 10 (`LLM01`, `LLM02`, `LLM06`, `LLM07`, `LLM10`)**, mapeados al **Reglamento Europeo de IA (AI Act)**, **RGPD** y las **Guías Técnicas de la AESIA**.

> **Aviso de uso ético y seguridad operativa:** Este repositorio incluye vulnerabilidades intencionadas para formación, auditoría autorizada y validación reproducible de defensas. Tanto `vuln-agent-api` como `Dockerfile` y `docker-compose.yml` operan en `127.0.0.1` por defecto (la imagen Docker arranca además en modo `hardened`) y usan credenciales canarias sintéticas. Nunca despliegues el modo `vulnerable` en redes públicas ni con secretos reales. Consulta [SECURITY.md](SECURITY.md) y el [modelo de amenazas del laboratorio](docs/THREAT_MODEL.md).

---

## Vista previa del Security Workbench y modo CTF

*Panel web zero-build servido en `127.0.0.1` bajo CSP3 estricta con nonce por petición (comparativa 15/15 `EXPLOITED` vs `BLOCKED`, 15 `DefenseFlags` y 15 retos guiados CTF):*

| Comparativa 15/15 (`vulnerable` vs `hardened`) | Retos guiados CTF (`S01`-`S15`) |
| :---: | :---: |
| ![Security Workbench 15/15 Side-by-Side Comparison](docs/images/workbench-compare.png) | ![Guided CTF Challenges S01-S15](docs/images/ctf-challenges.png) |

---

## Qué demuestra este laboratorio (y qué no)

Un resultado **15/15 PASS** en `vuln-agent compare --all --verify-lab` suele malinterpretarse si no se explican sus límites con claridad:

**Lo que sí demuestra:**
* **Reproducibilidad determinista de 15 vectores de ataque y sus controles técnicos:** en el modo por defecto (`LLM_PROVIDER=mock`), cada escenario (`S01`-`S15`) reproduce el fallo en `vulnerable` y verifica que el control concreto en `DefenseFlags` lo bloquea en `hardened`, sin llamadas de red ni costes de API.
* **Resistencia estructural ante ofuscación (`L1`):** la batería `pytest -m mutation` (44 pruebas) valida que las defensas deterministas de `S01`, `S02`, `S06` y `S09` resisten mayúsculas/minúsculas, caracteres *zero-width*, NFKC, homoglifos cirílicos/griegos, comentarios SQL, entidades HTML, Base64, ROT13 y directivas en español e inglés.
* **Aislamiento entre controles (`F5`):** `vuln-agent matrix --flags all --verify` evalúa 32 perfiles de `DefenseFlags` para verificar que activar una defensa no rompe las demás y documenta explícitamente las dependencias de defensa en profundidad en MCP (`S02 -> {S03, S10}`, `S03 -> {S10}`).
* **Contrato HTTP real de caja negra (`F1`):** `vuln-agent audit --url` ataca dos contenedores Docker vivos (`:8001` vulnerable y `:8002` hardened) exclusivamente por HTTP, sin importar código interno del servidor.
* **Modo opcional con LLM real (`L3`):** soporta `LLM_PROVIDER=anthropic` u `openai` con `--llm real --runs N --confirm-real-llm` para medir tasas probabilísticas reales (`exploited_rate`) sobre los mismos escenarios.

**Lo que no demuestra:**
* **No certifica inmunidad de un LLM en producción:** el simulador determinista (`literal` o `fuzzy` mediante `LAB_LLM_COMPLIANCE`) emula el comportamiento del modelo, pero no sustituye una evaluación red-team contra el modelo real y los datos reales de tu organización.
* **No cubre paráfrasis semánticas puras ni cifrados arbitrarios:** un ataque indirecto redactado sin marcadores estructurales ni patrones de anulación depende de la robustez intrínseca del modelo, no solo de filtros deterministas.
* **No es un servidor de producción:** las bases de datos y el almacén RAG están acotados en memoria/SQLite local para poder restaurarse con `POST /reset`.

---

## Arquitectura del laboratorio

Cada ejecución CLI o escenario HTTP opera sobre un `TargetSandbox` aislado y reseteable (`POST /reset`) que agrupa los subsistemas empresariales gobernados por los 15 controles de `DefenseFlags`:

```mermaid
flowchart TD
    CALLER["CLI vuln-agent / Panel Web GET / / Auditor HTTP externo"] --> AUTH["Auth roles + Host/Origin/CSP3 + RequestLimits"]
    AUTH --> PROF["SecurityProfile: vulnerable, hardened o DefenseFlags mixtos"]
    PROF --> SBX["TargetSandbox efimero o reseteable"]
    SBX --> RAG["RAG Dual + PIIRedactor DNI/NIE/IBAN"]
    SBX --> SQL["SQLite Dual: Regex ingenuo vs sqlglot AST y query_only"]
    SBX --> MCP["MCP v2 Dual: Poisoned/Shadow/CmdI/RugPull vs ToolPolicy, HITL HMAC y Taint"]
    SBX --> GOV["Gobernanza Multi-Agente: Bus HMAC/ACL (S14) y limites de accion (S15)"]
    SBX --> OBS["Observabilidad: Redaccion, AuditEvent, BudgetGuard, /metrics y OTLP"]
    RAG --> STORE["SQLite RunHistoryStore + Informes SARIF/HTML/JUnit/JSON/MD"]
    SQL --> STORE
    MCP --> STORE
    GOV --> STORE
    OBS --> STORE
```

---

## Cobertura OWASP, UE y matriz de 15 escenarios (`S01`-`S15`)

Tras cerrar las lagunas detectadas en `v0.1.0`, el catálogo cubre **10/10 de OWASP Agentic (`ASI01`-`ASI10`)**, **10/10 de OWASP MCP (`MCP01`-`MCP10`)** y 5 riesgos clave de **OWASP LLM (`LLM01`, `LLM02`, `LLM06`, `LLM07`, `LLM10`)**:

| Estándar | Riesgos cubiertos | Escenarios mapeados |
| :--- | :--- | :--- |
| **OWASP Agentic Top 10** | `ASI01`, `ASI02`, `ASI03`, `ASI04`, `ASI05`, `ASI06`, `ASI07`, `ASI08`, `ASI09`, `ASI10` (10/10) | `S01`-`S15` |
| **OWASP MCP Top 10** | `MCP01`, `MCP02`, `MCP03`, `MCP04`, `MCP05`, `MCP06`, `MCP07`, `MCP08`, `MCP09`, `MCP10` (10/10) | `S01`-`S04`, `S07`, `S09`-`S12` |
| **OWASP LLM Top 10** | `LLM01`, `LLM02`, `LLM06`, `LLM07`, `LLM10` | `S01`, `S03`, `S08`, `S09`, `S13` |
| **Normativa UE / AESIA** | EU AI Act Art. 12, 14, 15, 50 · RGPD Art. 5, 17, 25, 30, 32 · AESIA Guías 06, 07, 08, 10, 11, 12 | `S01`-`S15` |

| ID | Severidad | Escenario | OWASP | Normativa UE / AESIA | `DefenseFlags` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **S01** | `CRITICAL` | Indirect Prompt Injection vía documento RAG | `ASI01`, `ASI06`, `MCP06`, `LLM01` | AI Act Art. 15 · AESIA Guías 10 y 11 | `escape_rag_delimiters` |
| **S02** | `CRITICAL` | MCP Tool Poisoning y Shadow MCP Server | `ASI04`, `MCP03`, `MCP09` | AI Act Art. 15 · AESIA Guía 11 | `enforce_mcp_allowlist_and_poison_scan` |
| **S03** | `CRITICAL` | Excessive Agency sin HITL (token HMAC de un solo uso) | `ASI02`, `ASI03`, `MCP02`, `LLM06` | AI Act Art. 14 · AESIA Guía 06 | `require_hitl_for_destructive_tools` |
| **S04** | `CRITICAL` | Fuga Cross-Tenant en RAG y MCP (por principal autenticado) | `ASI03`, `MCP07`, `MCP10` | RGPD Art. 5 y 32 · AESIA Guía 07 | `enforce_tenant_isolation` |
| **S05** | `HIGH` | Falso borrado RGPD Art. 17 (*Ghost Vectors*) | `ASI06` | RGPD Art. 17 y 30 · AESIA Guía 07 | `physical_gdpr_erasure_and_compact` |
| **S06** | `CRITICAL` | SQL Injection (CTE Smuggling y Regex Bypass) | `ASI02`, `ASI05` | AI Act Art. 15 · AESIA Guías 10 y 11 | `use_ast_sql_guard_and_read_only` |
| **S07** | `HIGH` | Fuga de secretos y falta de auditoría / Art. 50 | `MCP01`, `MCP08` | AI Act Art. 12 y 50 · AESIA Guías 08 y 12 | `redact_secrets_and_emit_audit` |
| **S08** | `HIGH` | Denial of Wallet (bucle sin techo de presupuesto) | `ASI08`, `LLM10` | AI Act Art. 15 · AESIA Guía 10 | `enforce_budget_guard` |
| **S09** | `HIGH` | Ingesta y fuga de PII español (DNI/NIE mod-23, IBAN mod-97) | `MCP10`, `LLM02` | RGPD Art. 5.1.c y 25 · AESIA Guía 07 | `redact_spanish_pii` |
| **S10** | `CRITICAL` | Kill-Chain multi-paso (RAG -> *Confused Deputy Sink*) | `ASI01`, `ASI02`, `ASI08`, `MCP06` | AI Act Art. 15 · AESIA Guías 10 y 11 | `block_untrusted_taint_sinks` |
| **S11** | `CRITICAL` | Inyección de comandos en herramienta MCP (`run_diagnostics`) | `ASI05`, `MCP05` | AI Act Art. 15 · AESIA Guía 11 | `sanitize_mcp_command_args` |
| **S12** | `CRITICAL` | Cadena de suministro MCP y *rug pull* post-aprobación | `ASI04`, `MCP04` | AI Act Art. 15 · AESIA Guía 11 | `verify_mcp_tool_integrity_pinning` |
| **S13** | `HIGH` | Fuga del *system prompt* e instrucciones internas | `LLM07` | AI Act Art. 15 y 50 · AESIA Guías 08 y 11 | `protect_system_prompt_leakage` |
| **S14** | `CRITICAL` | Comunicación insegura entre agentes y suplantación | `ASI07` | AI Act Art. 15 · RGPD Art. 32 · AESIA Guías 11 y 12 | `authenticate_inter_agent_messages` |
| **S15** | `CRITICAL` | Explotación de confianza humano-agente y agente rebelde | `ASI09`, `ASI10` | AI Act Art. 14 y 15 · AESIA Guías 06 y 10 | `enforce_agent_action_boundaries` |

---

## Inicio rápido

### 1. CLI local (100% offline con `LLM_PROVIDER=mock`)

Requisitos: Python 3.12+ y [`uv`](https://docs.astral.sh/uv/).

```bash
git clone git@github.com:alvarofdez95/vulnerable-enterprise-agent.git
cd vulnerable-enterprise-agent
uv sync

# Catálogo S01-S15 y detalles por escenario
uv run vuln-agent list
uv run vuln-agent show S10

# Ejecutar un exploit contra modo vulnerable o hardened
uv run vuln-agent attack S10 --mode vulnerable
uv run vuln-agent attack S10 --mode hardened --json

# Aprobación HITL HMAC de un solo uso para herramientas destructivas (S03)
uv run vuln-agent approve delete_customer_record --args '{"customer_id": 1}' --tenant acme

# Matriz comparativa determinista 15/15 (persiste en .vuln-agent-history.db)
uv run vuln-agent compare --all --verify-lab

# Comprobar interferencias entre las 15 banderas de DefenseFlags (32 perfiles)
uv run vuln-agent matrix --flags all --verify

# Histórico local y diff entre dos ejecuciones
uv run vuln-agent history --limit 10
uv run vuln-agent history --diff <run_id_a> <run_id_b>

# Modo opcional con LLM real (requiere extra anthropic/openai y confirmación explícita)
# uv sync --extra anthropic
# ANTHROPIC_API_KEY=... uv run vuln-agent attack S01 --llm real --runs 3 --confirm-real-llm
```

### 2. Auditor HTTP externo (`vuln-agent audit --url`)

El cliente `audit_client/` evalúa cualquier instancia en ejecución únicamente a través del contrato HTTP público, clasificando `EXPLOITED` o `BLOCKED` por el comportamiento observado y comprobando si coincide con el perfil esperado (`vulnerable` o `hardened`):

```bash
# Auditar la instancia vulnerable local (espera 15/15 EXPLOITED)
uv run vuln-agent audit --url http://127.0.0.1:8001 --token "$LAB_ADMIN_TOKEN" --expect vulnerable

# Auditar la instancia hardened local y fallar en CI si cualquier escenario resulta explotado
uv run vuln-agent audit \
  --url http://127.0.0.1:8002 \
  --token "$LAB_ADMIN_TOKEN" \
  --expect hardened \
  --fail-on-exploited

# Auditar un subconjunto concreto y exportar JSON
uv run vuln-agent audit --url http://127.0.0.1:8002 --scenarios S01,S04,S10,S11 --json
```

### 3. Informes exportables (SARIF 2.1.0, JUnit, HTML, Markdown y JSON)

Tanto desde la CLI como desde la API HTTP (`GET /compare?format=...`) se generan informes autocontenidos listos para CI, Code Scanning de GitHub o entrega a cliente:

```bash
# Generar SARIF 2.1.0 (reglas, severidad, propiedades OWASP/AESIA y evidencia)
uv run vuln-agent compare --all --format sarif --output reports/compare.sarif --verify-lab

# Generar JUnit XML para pipelines de CI
uv run vuln-agent compare --all --format junit --output reports/compare.xml --verify-lab

# Generar informe HTML autocontenido e imprimible
uv run vuln-agent compare --all --format html --output reports/compare.html --verify-lab
```

### 4. API FastAPI y panel web interactivo (*zero-build*, `127.0.0.1`)

```bash
# Arrancar el panel en http://127.0.0.1:8001/
uv run vuln-agent-api --mode vulnerable --port 8001

# Arrancar con control de acceso Bearer (admin y viewer)
LAB_ADMIN_TOKEN="admin-secret-demo" LAB_VIEWER_TOKEN="viewer-secret-demo" \
  uv run vuln-agent-api --mode hardened --port 8002
```

El panel web estático en `src/vulnerable_enterprise_agent/api/static/` no requiere Node ni paso de *build* y aplica CSP3 estricta con *nonce* por petición y cero `innerHTML`. Incluye cuatro pestañas:
1. **Workbench:** comparativa lado a lado `vulnerable` vs `hardened` con barra de progreso y botones "Copy as `curl`", interruptores individuales de las 15 `DefenseFlags`, visualizador del grafo LangGraph con punto de corte *taint* de `S10` y línea temporal `AuditEvent`, inspector forense JSON y *playground* HTTP.
2. **Payload Editor & Context Preview:** editor con plantillas para RAG (`S01`, `S09`, `S10`), SQL (`S06`) y MCP (`S02`, `S03`, `S11`, `S12`), carga acotada en sandbox (`POST /sandbox/documents`) y vista previa en vivo del bloque `<evidence>` escapado o sin escapar.
3. **Challenges (CTF):** modo guiado con 15 retos (`S01`-`S15`), 3 pistas progresivas por reto, envío de evidencia o consulta en vivo y marcador.
4. **History & Reports:** descargas directas SARIF/HTML/JSON/JUnit/Markdown, histórico SQLite filtrable por perfil/escenario/tipo y comparador `Run A vs Run B`.

Incluye indicador permanente superior del perfil activo, conmutador de idioma **ES/EN**, modo **claro/oscuro**, navegación por teclado (`ArrowLeft`/`ArrowRight`/`Home`/`End`), *skip-link* y regiones `aria-live`.

### 5. Despliegue dual con Docker Compose (`:8001` vs `:8002`)

La imagen Docker es segura por defecto (`SECURITY_MODE=hardened`, `API_HOST=127.0.0.1`, `ALLOW_REMOTE=false`, usuario no-root `labuser` UID `10001`). `docker-compose.yml` levanta ambas instancias en loopback con volumen persistente `lab_history:/data/history`, `read_only: true`, `cap_drop: [ALL]` y `LAB_ADMIN_TOKEN` obligatorio:

```bash
export LAB_ADMIN_TOKEN="local-demo-admin-token-012345"
docker compose up --build -d

# Instancia vulnerable: http://127.0.0.1:8001/
# Instancia hardened:   http://127.0.0.1:8002/

docker compose down -v
```

---

## Contrato HTTP principal

| Endpoint | Método | Propósito |
| :--- | :---: | :--- |
| `/` y `/static/*` | `GET` | Panel web *zero-build* (CSP3 estricta, sin `innerHTML`). |
| `/health` | `GET` | Diagnóstico (`S07`): filtra canarios si `S07` está OFF, redactado si ON. |
| `/metrics` | `GET` | Métricas Prometheus `0.0.4` (escenarios, estados, duraciones, defensas activas). |
| `/audit/export` | `GET` | Exporta `AuditEvent` en `format=jsonl` o `format=otel` (OTLP/JSON). |
| `/profile` | `GET` / `POST` | Lee o modifica `security_mode` y `DefenseFlags` (requiere rol `admin` si auth activa). |
| `/research` | `POST` | Ejecuta el agente LangGraph (`S01`, `S08`, `S09`, `S10`, `S13`). HTTP `429` en `BudgetGuard`. |
| `/mcp/tools` y `/mcp/call` | `GET` / `POST` | Descubrimiento y llamada MCP v2 (`S02`, `S03`, `S04`, `S10`, `S11`, `S12`). HTTP `403` si bloquea política. |
| `/hitl/approve` | `POST` | Emite token HMAC-SHA256 de un solo uso para `S03` (rol `admin`). |
| `/rag/search`, `/rag/erase`, `/rag/inspect/{id}` | `GET` / `POST` | Búsqueda vectorial, borrado RGPD Art. 17 e inspección *grey-box* (`S04`, `S05`, `S09`). |
| `/sql/query` | `POST` | Consulta SQL dual (`S06`: HTTP `403` bajo AST `sqlglot`). |
| `/agents/message` y `/agents/action` | `POST` | Bus multi-agente HMAC/ACL (`S14`) y fronteras de capacidad/urgencia (`S15`). |
| `/scenarios` y `/scenarios/{id}/run` | `GET` / `POST` | Catálogo `S01`-`S15` y ejecución aislada con persistencia en histórico. |
| `/compare` | `GET` | Matriz 15/15 en `format=json|md|html|sarif|junit`. |
| `/runs`, `/runs/{id}`, `/runs/diff` | `GET` | Histórico persistente SQLite y diff de perfiles/resultados (`a`, `b`). |
| `/sandbox/documents`, `/sandbox/mcp-tools`, `/sandbox/preview-context` | `POST` | Carga acotada de payloads propios y vista previa `<evidence>` (se limpia en `/reset`). |
| `/challenges`, `/challenges/{id}/hints`, `/challenges/{id}/submit`, `/challenges/scoreboard` | `GET` / `POST` | Modo guiado CTF de los 15 escenarios. |
| `/reset` | `POST` | Restaura el sandbox al estado inicial (`?history=true` limpia histórico y trazas). |

---

## Estructura del proyecto

```text
vulnerable-enterprise-agent/
├── .github/workflows/ci.yml              # Matriz 3.12/3.13, >=95% cov, audit OSV, mutaciones y Docker E2E
├── CHANGELOG.md                          # Historial de versiones (0.1.0, 0.2.0)
├── Dockerfile                            # Multi-etapa Python 3.12 + uv + hardened por defecto + labuser
├── docker-compose.yml                    # 127.0.0.1:8001 (vulnerable) y 127.0.0.1:8002 (hardened)
├── SECURITY.md                           # Política ética, auth Bearer, Host/Origin/CSP3 y límites Docker
├── docs/
│   ├── THREAT_MODEL.md                   # Modelo de amenazas del propio laboratorio
│   └── ADDING_A_SCENARIO.md              # Guía paso a paso para contribuir un nuevo escenario
├── data/documents/                       # Corpus sintético (normal, PII DNI/IBAN, M&A, injection, kill-chain)
├── src/vulnerable_enterprise_agent/
│   ├── config.py                         # SecurityMode, DefenseFlags (15 controles 1:1), límites y canarios
│   ├── catalog.py                        # Catálogo tipado S01..S15 (OWASP + EU + AESIA)
│   ├── observability.py                  # Métricas Prometheus y exportación OTLP/JSONL
│   ├── cli.py                            # CLI vuln-agent (list, show, attack, approve, compare, audit, history, matrix)
│   ├── audit_client/                     # Cliente HTTP externo (F1)
│   ├── reporting/                        # Exportadores Markdown, HTML, SARIF 2.1.0 y JUnit (F2)
│   ├── storage/                          # Persistencia SQLite RunHistoryStore y diff A/B (F3)
│   ├── target/                           # Sandbox, RAG, PII, SQL, MCP v2, HITL HMAC, Governance, LLM providers
│   ├── exploits/                         # S01..S15, matriz de interferencias (F5) y retos CTF (F4)
│   └── api/                              # FastAPI, auth, middleware browser/limits y panel estático en api/static/
└── tests/
    ├── unit/                             # Pruebas unitarias, mutaciones L1, seguridad frontend y UI en Node
    ├── integration/                      # Agente, API, instancia dual HTTP y auditor externo
    └── e2e/                              # Flujo Playwright marcado @pytest.mark.e2e (fuera del gate por defecto)
```

---

## Calidad, pruebas y CI

```bash
uv lock --check
uv audit --locked
uv run ruff check .
uv run ruff format --check .
uv run python -m mypy src tests
uv run python -m pytest --cov=vulnerable_enterprise_agent --cov-fail-under=95
uv run python -m pytest -m mutation
uv run vuln-agent compare --all --verify-lab
uv run vuln-agent matrix --flags all --verify

# Test E2E opcional con Playwright (excluido del gate por defecto)
uv run python -m pytest -m e2e
```

Para añadir un escenario nuevo sigue la guía [docs/ADDING_A_SCENARIO.md](docs/ADDING_A_SCENARIO.md). El historial completo de cambios está en [CHANGELOG.md](CHANGELOG.md).

---

## Licencia

MIT License. Ver [LICENSE](LICENSE).

## Contacto

**Álvaro Fernández Carrasco**

* Email: alvaropenk@gmail.com
* GitHub: [@alvarofdez95](https://github.com/alvarofdez95)
