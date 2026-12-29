# Adding a New Security Scenario

This guide walks through every file required to add a new scenario (for example `S16`) while keeping the 1:1 `DefenseFlags` mapping, interference matrix, external HTTP auditor, CTF challenge mode, and >= 95% coverage CI gate green.

---

## Prerequisites & Core Invariants

Before writing code, keep these repository invariants in mind:
1. **1:1 defense flag mapping:** every scenario owns exactly one boolean field in `DefenseFlags`.
2. **Reproducible dual behavior:** in `LLM_PROVIDER=mock`, the scenario MUST evaluate to `EXPLOITED` under `vulnerable` and `BLOCKED` under `hardened`.
3. **Zero real secrets or network calls:** use synthetic `CANARY_*` values and offline fixtures only.
4. **No unintended flag interference:** enabling the new flag alone must block the new scenario without breaking any unrelated scenario (unless explicitly documented in `exploits/matrix.py`).

---

## Step-by-Step Checklist

### 1. Add the Defense Flag (`src/vulnerable_enterprise_agent/config.py`)
* Add a descriptive boolean field to `DefenseFlags` (default `False`).
* Confirm `DefenseFlags.all_enabled()` and `DefenseFlags.all_disabled()` pick it up automatically (they iterate `cls.model_fields`).
* Update `tests/unit/test_config.py` if any assertion checks `total_controls`.

### 2. Register the Scenario in the Catalog (`src/vulnerable_enterprise_agent/catalog.py`)
* Append `"S16"` to the `ScenarioId` `Literal`.
* Add a `ScenarioSpec` entry to `SCENARIO_CATALOG` with:
  * `scenario_id`, `title`, `severity` (`critical` | `high` | `medium`)
  * `owasp_agentic`, `owasp_mcp`, `owasp_llm`
  * `eu_regulations` and `aesia_guides`
  * `defense_flag` (validated automatically against `DefenseFlags.model_fields`)
  * `target_components`, `vulnerable_behavior`, `hardened_defense`

### 3. Implement the Dual Target Behavior (`src/vulnerable_enterprise_agent/target/`)
* Implement the vulnerable path (when the new flag is `False`) and the hardened control (when the flag is `True`) in the appropriate subsystem (`rag.py`, `sql.py`, `mcp_client.py`, `mcp_server.py`, `governance.py`, `agent.py`, etc.).
* Wire initialization and clean restoration inside `TargetSandbox` (`target/sandbox.py`) so `POST /reset` restores a clean state.
* If the scenario needs a dedicated HTTP endpoint, add it in `src/vulnerable_enterprise_agent/api/app.py` with typed Pydantic request/response models and appropriate status codes (`403` for policy block, `429` for budget/rate guard).

### 4. Implement the Reproducible Exploit (`src/vulnerable_enterprise_agent/exploits/`)
* Add `async def run_s16(sandbox: TargetSandbox) -> ExploitResult:` in a scenario module (e.g. `scenarios_s11_s15.py` or a new `scenarios_s16_s20.py`).
* Return a complete `ExploitResult` including `status` (`EXPLOITED` | `BLOCKED`), `evidence_captured`, `impact_summary`, `mitigating_control`, and `duration_ms`.
* Register `"S16": run_s16` in `EXPLOIT_REGISTRY` inside `src/vulnerable_enterprise_agent/exploits/runner.py`.
* Update `_VALID_SCENARIO_SET` or catalog imports if cached in `api/app.py` (it derives automatically from `SCENARIO_CATALOG`).

### 5. Add the External HTTP Audit Probe (`src/vulnerable_enterprise_agent/audit_client/client.py`)
* Add an HTTP-only probe method `_probe_s16(...)` to `ExternalHTTPAuditor` that interacts solely through HTTP endpoints (no internal Python imports of `TargetSandbox`).
* Register it in `_PROBE_REGISTRY` so `vuln-agent audit --url` and the Docker E2E CI job cover the new scenario automatically.

### 6. Add the Guided CTF Challenge (`src/vulnerable_enterprise_agent/exploits/challenges.py`)
* Add a `ChallengeDefinition` entry for `"S16"` with objective, difficulty, points, 3 progressive hints, and proof indicators so `/challenges` and the UI CTF tab stay aligned with the full catalog.

### 7. Update the Web Workbench Metadata (`src/vulnerable_enterprise_agent/api/static/`)
* Add `["S16", "<defense_flag>", "<short label>"]` to `FLAG_META` in `api/static/flags.js`.
* Optionally add a playground preset in `PRESETS` (`api/static/flags.js`) and an `<option value="S16">S16</option>` in `#hist-filter-scenario` (`api/static/index.html`).
* Follow U2 frontend security rules strictly: use `createSafeElement()` and `textContent` only (zero `innerHTML`, zero inline `style=` or `on*=` attributes).

### 8. Write Unit, Mutation, and Integration Tests (`tests/`)
* **Unit exploit tests:** verify `S16` is `EXPLOITED` in `vulnerable`, `BLOCKED` in `hardened`, and `BLOCKED` when **only** its defense flag is enabled (`DefenseFlags(<flag>=True)`).
* **Mutation tests (`@pytest.mark.mutation`):** if the defense relies on input/output inspection, add obfuscated variants (case shifts, zero-width chars, NFKC, homoglyphs, encoding) to `tests/unit/test_defense_mutations.py`.
* **Catalog & static tests:** update scenario count assertions in `tests/unit/test_catalog.py`, `tests/unit/test_static_dashboard.py`, and `tests/unit/test_custom_challenges.py` as needed.

### 9. Run Every Verification Gate & Update Docs
Run the full local quality gate before opening a PR:

```bash
uv lock --check
uv run ruff check .
uv run ruff format --check .
uv run python -m mypy src tests
for f in src/vulnerable_enterprise_agent/api/static/*.js; do node --check "$f"; done
uv run python -m pytest --cov=vulnerable_enterprise_agent --cov-fail-under=95
uv run python -m pytest -m mutation
uv run vuln-agent compare --all --verify-lab
uv run vuln-agent matrix --flags all --verify
```

Finally, update the scenario matrix and OWASP table in [README.md](../README.md) and record the addition in [CHANGELOG.md](../CHANGELOG.md).
