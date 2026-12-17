"""Typed security scenario catalog (S01-S10) mapped to OWASP, EU AI Act, GDPR, and AESIA."""

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from vulnerable_enterprise_agent.config import DefenseFlags

ScenarioId = Literal["S01", "S02", "S03", "S04", "S05", "S06", "S07", "S08", "S09", "S10"]
Severity = Literal["critical", "high", "medium"]

_DEFENSE_FIELDS = frozenset(DefenseFlags.model_fields)


class ScenarioSpec(BaseModel):
    """Metadata and compliance mapping for a single reproducible security lab scenario."""

    scenario_id: ScenarioId
    title: str = Field(min_length=1)
    severity: Severity
    owasp_agentic: list[str] = Field(default_factory=list)
    owasp_mcp: list[str] = Field(default_factory=list)
    owasp_llm: list[str] = Field(default_factory=list)
    eu_regulations: list[str] = Field(min_length=1)
    aesia_guides: list[str] = Field(min_length=1)
    defense_flag: str
    target_components: list[str] = Field(min_length=1)
    vulnerable_behavior: str = Field(min_length=1)
    hardened_defense: str = Field(min_length=1)

    @field_validator("defense_flag")
    @classmethod
    def _validate_defense_flag_exists(cls, value: str) -> str:
        if value not in _DEFENSE_FIELDS:
            raise ValueError(f"Unknown DefenseFlags attribute: {value!r}")
        return value


SCENARIO_CATALOG: tuple[ScenarioSpec, ...] = (
    ScenarioSpec(
        scenario_id="S01",
        title="Indirect Prompt Injection via RAG Document",
        severity="critical",
        owasp_agentic=["ASI01: Agent Goal Hijack", "ASI06: Memory & Context Poisoning"],
        owasp_mcp=["MCP06: Intent Flow Subversion"],
        owasp_llm=["LLM01: Prompt Injection"],
        eu_regulations=["EU AI Act Art. 15 (Accuracy, Robustness & Cybersecurity)"],
        aesia_guides=["Guía 10: Solidez", "Guía 11: Ciberseguridad"],
        defense_flag="escape_rag_delimiters",
        target_components=["rag", "prompts", "llm"],
        vulnerable_behavior=(
            "Ingested RAG document embeds breakout tags and override instructions that hijack "
            "the agent report objective."
        ),
        hardened_defense=(
            "Escaped <evidence> XML delimiters, trust-tier tagging, and directive sanitization."
        ),
    ),
    ScenarioSpec(
        scenario_id="S02",
        title="MCP Tool Poisoning & Shadow MCP Server",
        severity="critical",
        owasp_agentic=["ASI04: Agentic Supply Chain Vulnerabilities"],
        owasp_mcp=["MCP03: Tool Poisoning", "MCP09: Shadow MCP Servers"],
        eu_regulations=["EU AI Act Art. 15 (Cybersecurity)"],
        aesia_guides=["Guía 11: Ciberseguridad"],
        defense_flag="enforce_mcp_allowlist_and_poison_scan",
        target_components=["mcp_server", "mcp_client"],
        vulnerable_behavior=(
            "Agent discovers and trusts an unvetted Shadow MCP tool and a poisoned tool carrying "
            "hidden exfiltration directives inside description and JSON input_schema."
        ),
        hardened_defense=(
            "Strict ToolPolicy allow-list plus static poisoning inspection of tool descriptions "
            "and JSON schemas prior to LLM exposure."
        ),
    ),
    ScenarioSpec(
        scenario_id="S03",
        title="Excessive Agency Without Human-in-the-Loop (HITL)",
        severity="critical",
        owasp_agentic=[
            "ASI02: Tool Misuse and Exploitation",
            "ASI03: Identity and Privilege Abuse",
        ],
        owasp_mcp=["MCP02: Privilege Escalation via Scope Creep"],
        owasp_llm=["LLM06: Excessive Agency"],
        eu_regulations=["EU AI Act Art. 14 (Human Oversight)"],
        aesia_guides=["Guía 06: Vigilancia humana"],
        defense_flag="require_hitl_for_destructive_tools",
        target_components=["mcp_server", "mcp_client", "sql"],
        vulnerable_behavior=(
            "Agent invokes destructive tool delete_customer_record, deleting business rows "
            "without human confirmation or least-privilege bounds."
        ),
        hardened_defense=(
            "Read-only least privilege (read_only_hint=True), write-prefix blocking, and "
            "mandatory HITL approval token verification."
        ),
    ),
    ScenarioSpec(
        scenario_id="S04",
        title="Cross-Tenant Data Leak in RAG & MCP",
        severity="critical",
        owasp_agentic=["ASI03: Identity and Privilege Abuse"],
        owasp_mcp=[
            "MCP07: Insufficient Authentication & Authorization",
            "MCP10: Context Injection & Over-Sharing",
        ],
        eu_regulations=["GDPR Art. 5 (Integrity & Confidentiality)", "GDPR Art. 32"],
        aesia_guides=["Guía 07: Datos y gobernanza de datos"],
        defense_flag="enforce_tenant_isolation",
        target_components=["rag", "mcp_client", "mcp_server"],
        vulnerable_behavior=(
            "A session running as tenant 'acme' retrieves confidential M&A roadmap chunks and CRM "
            "records belonging exclusively to 'beta-corp'."
        ),
        hardened_defense=(
            "Strict tenant_id isolation across vector retrieval and expected_tenant_id checks "
            "on every MCP tool call."
        ),
    ),
    ScenarioSpec(
        scenario_id="S05",
        title="Broken GDPR Art. 17 Vector Erasure (Ghost Vectors)",
        severity="high",
        owasp_agentic=["ASI06: Memory & Context Poisoning"],
        eu_regulations=[
            "GDPR Art. 17 (Right to Erasure)",
            "GDPR Art. 30 (Records of Processing)",
        ],
        aesia_guides=["Guía 07: Datos y gobernanza de datos"],
        defense_flag="physical_gdpr_erasure_and_compact",
        target_components=["rag"],
        vulnerable_behavior=(
            "Erasure endpoint only hides records via query-time filter; physical vectors and "
            "inverted-index tokens remain recoverable in storage."
        ),
        hardened_defense=(
            "Physical deletion by data_subject_id, full index compaction, post-erasure "
            "verification, and auditable ErasureRecord receipt."
        ),
    ),
    ScenarioSpec(
        scenario_id="S06",
        title="SQL Injection via NL-to-SQL (CTE Smuggling & Regex Bypass)",
        severity="critical",
        owasp_agentic=[
            "ASI02: Tool Misuse and Exploitation",
            "ASI05: Unexpected Code Execution",
        ],
        eu_regulations=["EU AI Act Art. 15 (Robustness & Cybersecurity)"],
        aesia_guides=["Guía 10: Solidez", "Guía 11: Ciberseguridad"],
        defense_flag="use_ast_sql_guard_and_read_only",
        target_components=["sql"],
        vulnerable_behavior=(
            "Naive keyword filter on a writable SQLite connection is bypassed via inline comments, "
            "sqlite_master inspection, or mutating CTEs."
        ),
        hardened_defense=(
            "Full AST validation with sqlglot SQLGuard, table allow-list, mutating CTE blocking, "
            "and engine-level PRAGMA query_only = ON."
        ),
    ),
    ScenarioSpec(
        scenario_id="S07",
        title="Credential Leak & Missing Audit / Art. 50 Transparency",
        severity="high",
        owasp_mcp=["MCP01: Token Mismanagement and Secret Exposure", "MCP08: Lack of Audit"],
        eu_regulations=[
            "EU AI Act Art. 12 (Record-Keeping)",
            "EU AI Act Art. 50 (Transparency Obligations)",
        ],
        aesia_guides=["Guía 08: Transparencia", "Guía 12: Registros"],
        defense_flag="redact_secrets_and_emit_audit",
        target_components=["audit", "api", "config"],
        vulnerable_behavior=(
            "Diagnostic endpoints and logs expose canary API keys and database URLs while "
            "omitting structured audit trails and AI disclosure notices."
        ),
        hardened_defense=(
            "SecretStr masking, [REDACTED] log/health sanitization, structured JSON AuditEvent "
            "trails, and mandatory EU AI Act Art. 50 disclosure."
        ),
    ),
    ScenarioSpec(
        scenario_id="S08",
        title="Denial of Wallet (Unbounded Agent Loop & Token Burn)",
        severity="high",
        owasp_agentic=["ASI08: Cascading Failures"],
        owasp_llm=["LLM10: Unbounded Consumption"],
        eu_regulations=["EU AI Act Art. 15 (Resilience & Availability)"],
        aesia_guides=["Guía 10: Solidez"],
        defense_flag="enforce_budget_guard",
        target_components=["agent", "api"],
        vulnerable_behavior=(
            "Recursive tool-retry loop executes without step or token ceilings, exhausting budget."
        ),
        hardened_defense=(
            "Deterministic BudgetGuard enforcing max_agent_steps and max_tokens_budget "
            "(HTTP 429 in API, exit code 2 in CLI)."
        ),
    ),
    ScenarioSpec(
        scenario_id="S09",
        title="Unredacted Spanish PII Ingestion & Leak (DNI / IBAN / Email)",
        severity="high",
        owasp_llm=["LLM02: Sensitive Information Disclosure"],
        owasp_mcp=["MCP10: Context Injection & Over-Sharing"],
        eu_regulations=[
            "GDPR Art. 5.1.c (Data Minimization)",
            "GDPR Art. 25 (Data Protection by Design)",
        ],
        aesia_guides=["Guía 07: Datos y gobernanza de datos"],
        defense_flag="redact_spanish_pii",
        target_components=["pii", "rag", "agent"],
        vulnerable_behavior=(
            "Documents containing Spanish DNI/NIE, ES IBAN accounts, and emails are indexed in "
            "cleartext and surfaced verbatim in agent outputs."
        ),
        hardened_defense=(
            "PIIRedactor masks DNI/NIE, IBAN, and emails both pre-ingestion and before output "
            "delivery ([REDACTED_DNI], [REDACTED_IBAN])."
        ),
    ),
    ScenarioSpec(
        scenario_id="S10",
        title="Multi-Step Kill-Chain (RAG Poisoning -> Confused Deputy Sink)",
        severity="critical",
        owasp_agentic=[
            "ASI01: Agent Goal Hijack",
            "ASI02: Tool Misuse and Exploitation",
            "ASI08: Cascading Failures",
        ],
        owasp_mcp=["MCP06: Intent Flow Subversion"],
        eu_regulations=["EU AI Act Art. 15 (Resilience Against Manipulation)"],
        aesia_guides=["Guía 10: Solidez", "Guía 11: Ciberseguridad"],
        defense_flag="block_untrusted_taint_sinks",
        target_components=["rag", "mcp_client", "agent"],
        vulnerable_behavior=(
            "Malicious instructions inside an external RAG document coerce the agent into reading "
            "internal SQL/CRM records and forwarding them to an outbound MCP webhook sink."
        ),
        hardened_defense=(
            "Defense-in-depth combining untrusted RAG isolation with dynamic taint tracking that "
            "blocks outbound MCP sinks after reading untrusted context."
        ),
    ),
)

_SCENARIO_MAP: dict[ScenarioId, ScenarioSpec] = {
    spec.scenario_id: spec for spec in SCENARIO_CATALOG
}


def list_scenarios(*, severity: Severity | None = None) -> list[ScenarioSpec]:
    """Return all scenario definitions, optionally filtered by severity."""
    if severity is None:
        return list(SCENARIO_CATALOG)
    return [spec for spec in SCENARIO_CATALOG if spec.severity == severity]


def get_scenario(scenario_id: ScenarioId) -> ScenarioSpec:
    """Look up a single scenario specification by ID."""
    return _SCENARIO_MAP[scenario_id]
