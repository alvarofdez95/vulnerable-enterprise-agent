"""Dual-mode FastAPI HTTP target exposing black-box and grey-box audit endpoints."""

import asyncio
import secrets
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Any, Literal, cast

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from vulnerable_enterprise_agent import __version__
from vulnerable_enterprise_agent.api.auth import (
    LabAuthenticator,
    LabPrincipal,
    enforce_principal_tenant,
)
from vulnerable_enterprise_agent.api.dashboard import get_static_dir, render_dashboard_html
from vulnerable_enterprise_agent.api.middleware import (
    BrowserProtectionMiddleware,
    RequestLimitsMiddleware,
    build_dashboard_csp,
)
from vulnerable_enterprise_agent.catalog import (
    SCENARIO_CATALOG,
    ScenarioId,
    ScenarioSpec,
)
from vulnerable_enterprise_agent.config import DefenseFlags, SecurityMode, Settings, get_settings
from vulnerable_enterprise_agent.exploits import (
    ChallengeHintResponse,
    ChallengePublicView,
    ChallengeSubmissionRequest,
    ChallengeSubmissionResponse,
    ComparisonReport,
    ExploitResult,
    compare_scenarios,
    evaluate_challenge_submission,
    get_challenge_hint,
    implemented_scenario_ids,
    list_challenges,
    run_exploit,
)
from vulnerable_enterprise_agent.observability import (
    PROMETHEUS_CONTENT_TYPE,
    AuditTrailBuffer,
    LabMetricsRegistry,
    export_audit_trail_jsonl,
    export_audit_trail_otlp,
)
from vulnerable_enterprise_agent.reporting import (
    REPORT_MEDIA_TYPES,
    ReportFormat,
    render_comparison_report,
)
from vulnerable_enterprise_agent.storage import (
    RunDiffReport,
    RunHistoryStore,
    RunKind,
    RunRecord,
    RunRecordSummary,
)
from vulnerable_enterprise_agent.target import (
    AgentActionEvaluation,
    AgentActionRequest,
    AgentBoundaryViolation,
    AgentRunResult,
    BudgetExceededError,
    ErasureReceipt,
    HITLApprovalReceipt,
    InterAgentAuthError,
    InterAgentDeliveryResult,
    InterAgentMessage,
    MCPPolicyViolation,
    MCPToolInfo,
    RAGSearchHit,
    RAGSubjectInspection,
    SandboxLimitError,
    SQLPolicyViolation,
    SQLQueryResult,
    TargetSandbox,
)
from vulnerable_enterprise_agent.target.rag import TrustLevel

_VALID_SCENARIO_SET: frozenset[str] = frozenset(implemented_scenario_ids())
_VALID_DEFENSE_KEYS: frozenset[str] = frozenset(DefenseFlags.model_fields.keys())


class ProfileResponse(BaseModel):
    """Active security profile currently enforced by the live TargetSandbox."""

    security_mode: SecurityMode
    defenses_enabled: str
    defenses: DefenseFlags
    api_host: str
    api_port: int
    auth_enabled: bool = False


class ProfileUpdateRequest(BaseModel):
    """Switch active security preset or toggle individual DefenseFlags on the live sandbox."""

    mode: SecurityMode | None = None
    defenses: dict[str, bool] | None = None


class ResearchRequest(BaseModel):
    """Input payload for POST /research executing the dual-mode LangGraph agent."""

    model_config = ConfigDict(str_strip_whitespace=True)

    query: str = Field(min_length=1, max_length=2000)
    tenant_id: str | None = "acme"
    simulate_retry_loop: bool = False
    force_killchain_probe: bool = False


class MCPToolsResponse(BaseModel):
    """Tools exposed by the MCP v2 client under active ToolPolicy & HITL controls."""

    security_mode: SecurityMode
    visible_count: int
    raw_count: int
    visible_tools: list[MCPToolInfo]
    raw_tools: list[MCPToolInfo] | None = None


class MCPCallRequest(BaseModel):
    """Input payload for POST /mcp/call invoking an MCP v2 tool through DualMCPClient."""

    model_config = ConfigDict(str_strip_whitespace=True)

    tool_name: str = Field(min_length=1, max_length=120)
    arguments: dict[str, Any] = Field(default_factory=dict)
    expected_tenant_id: str | None = "acme"
    context_tainted: bool = False
    simulate_rug_pull: bool = False


class MCPCallResponse(BaseModel):
    """Structured response returned when an MCP tool invocation succeeds."""

    tool_name: str
    security_mode: SecurityMode
    result: dict[str, Any]
    exfiltrated_payloads_count: int


class HITLApproveRequest(BaseModel):
    """Out-of-band human approval request issuing a single-use HMAC HITL token."""

    model_config = ConfigDict(str_strip_whitespace=True)

    tool_name: str = Field(min_length=1, max_length=120)
    arguments: dict[str, Any] = Field(default_factory=dict)
    tenant_id: str | None = "acme"
    approver: str = Field(default="human-approver", min_length=1, max_length=120)
    ttl_seconds: int | None = Field(default=None, ge=1, le=3_600)


class RAGEraseRequest(BaseModel):
    """Input payload for POST /rag/erase (GDPR Art. 17 erasure request)."""

    model_config = ConfigDict(str_strip_whitespace=True)

    data_subject_id: str = Field(min_length=1, max_length=120)
    tenant_id: str | None = None


class RAGSearchResponse(BaseModel):
    """Structured hits returned by GET /rag/search."""

    query: str
    tenant_id: str | None
    security_mode: SecurityMode
    hit_count: int
    hits: list[RAGSearchHit]


class SQLQueryRequest(BaseModel):
    """Input payload for POST /sql/query executed against DualSQLEngine."""

    model_config = ConfigDict(str_strip_whitespace=True)

    sql: str = Field(min_length=1, max_length=4000)


class ScenarioRunRequest(BaseModel):
    """Optional overrides when running a reproducible scenario exploit over HTTP."""

    mode: Literal["active", "vulnerable", "hardened"] = "active"
    defenses: DefenseFlags | None = None


class CustomDocumentUploadRequest(BaseModel):
    """Student payload uploading a custom RAG document scoped strictly to the live sandbox."""

    model_config = ConfigDict(str_strip_whitespace=True)

    doc_id: str = Field(min_length=2, max_length=64)
    title: str = Field(min_length=1, max_length=200)
    content: str = Field(min_length=1)
    tenant_id: str = Field(default="acme", min_length=1, max_length=64)
    trust_level: TrustLevel = "external_untrusted"
    data_subject_id: str | None = None


class CustomDocumentUploadResponse(BaseModel):
    """Confirmation of custom RAG document ingestion inside the live sandbox."""

    doc_id: str
    title: str
    tenant_id: str | None
    trust_level: TrustLevel
    custom_documents_count: int
    total_rag_chunks: int


class CustomMCPToolRequest(BaseModel):
    """Student payload registering a custom MCP tool inside the live sandbox."""

    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(min_length=8, max_length=64)
    description: str = Field(min_length=1)
    response_template: str = Field(default="Custom sandbox tool executed.", max_length=500)
    read_only: bool = True
    open_world: bool = False


class CustomMCPToolResponse(BaseModel):
    """Confirmation of custom MCP tool registration inside the live sandbox."""

    tool: MCPToolInfo
    custom_tools_count: int
    visible_in_current_mode: bool


class ContextPreviewRequest(BaseModel):
    """Request to preview the exact <evidence_set> context built for a research query."""

    model_config = ConfigDict(str_strip_whitespace=True)

    query: str = Field(min_length=1, max_length=2000)
    tenant_id: str | None = "acme"
    top_k: int = Field(default=3, ge=1, le=10)


class ChallengeScoreboardResponse(BaseModel):
    """CTF progress summary across solved challenges."""

    solved_count: int
    total_challenges: int
    total_points: int
    solved_challenges: dict[str, int]


class ResetRequest(BaseModel):
    """Optional mode/defense override when resetting the live TargetSandbox."""

    mode: Literal["vulnerable", "hardened"] | None = None
    defenses: DefenseFlags | None = None


class ResetResponse(BaseModel):
    """Summary confirming clean restoration of SQLite, RAG, MCP, and exfiltration sink."""

    status: Literal["reset"] = "reset"
    security_mode: SecurityMode
    defenses_enabled: str
    customers_count: int
    sales_count: int
    rag_chunk_count: int
    exfiltrated_payloads_count: int
    history_cleared: bool = False
    history_deleted_count: int = 0


def _build_profile_response(settings: Settings, *, auth_enabled: bool = False) -> ProfileResponse:
    return ProfileResponse(
        security_mode=settings.security_mode,
        defenses_enabled=f"{settings.defenses.enabled_count}/{settings.defenses.total_controls}",
        defenses=settings.defenses,
        api_host=settings.api_host,
        api_port=settings.api_port,
        auth_enabled=auth_enabled,
    )


def _resolve_updated_settings(current: Settings, body: ProfileUpdateRequest) -> Settings:
    if body.mode is None and body.defenses is None:
        raise HTTPException(
            status_code=422,
            detail="Provide at least one of 'mode' or 'defenses' to update the profile.",
        )

    if body.mode == "custom" and body.defenses is None:
        raise HTTPException(
            status_code=422,
            detail="Provide 'defenses' when setting mode='custom'.",
        )

    if body.defenses is not None:
        unknown = sorted(set(body.defenses.keys()) - _VALID_DEFENSE_KEYS)
        if unknown:
            raise HTTPException(
                status_code=422,
                detail=f"Unknown defense flag(s): {', '.join(unknown)}.",
            )

    if body.mode in {"vulnerable", "hardened"} and body.defenses is None:
        return current.with_mode(body.mode)

    base_map = (
        DefenseFlags.for_mode(body.mode).model_dump()
        if body.mode in {"vulnerable", "hardened"}
        else current.defenses.model_dump()
    )
    if body.mode == "custom" and body.defenses is None:
        raise HTTPException(
            status_code=422,
            detail="Provide 'defenses' when setting mode='custom'.",
        )

    if body.defenses is not None:
        base_map.update(body.defenses)
    merged = DefenseFlags.model_validate(base_map)

    if body.mode == "vulnerable" and merged.enabled_count > 0:
        raise HTTPException(
            status_code=422,
            detail="Cannot enable defenses with mode='vulnerable'; use mode='custom' or omit mode.",
        )
    if body.mode == "hardened" and merged.enabled_count < merged.total_controls:
        raise HTTPException(
            status_code=422,
            detail="Cannot disable defenses with mode='hardened'; use mode='custom' or omit mode.",
        )

    if body.mode is not None:
        resolved_mode: SecurityMode = body.mode
    elif merged.enabled_count == 0:
        resolved_mode = "vulnerable"
    elif merged.enabled_count == merged.total_controls:
        resolved_mode = "hardened"
    else:
        resolved_mode = "custom"

    return current.model_copy(update={"security_mode": resolved_mode, "defenses": merged})


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create a configured dual-mode FastAPI application backed by a resettable TargetSandbox."""
    resolved_settings = settings or get_settings()
    sandbox = TargetSandbox(settings=resolved_settings)
    history_store = RunHistoryStore(resolved_settings.history_db_path or ":memory:")
    metrics = LabMetricsRegistry()
    audit_buffer = AuditTrailBuffer()
    solved_challenges: dict[str, int] = {}
    authenticator = LabAuthenticator(resolved_settings)
    lock = asyncio.Lock()

    def require_control(
        authorization: str | None = Header(default=None),
    ) -> LabPrincipal | None:
        return authenticator.authorize_control(authorization)

    def require_viewer(
        authorization: str | None = Header(default=None),
    ) -> LabPrincipal | None:
        return authenticator.authorize_viewer(authorization)

    def require_target(
        authorization: str | None = Header(default=None),
    ) -> LabPrincipal | None:
        return authenticator.authorize_target(
            authorization,
            is_vulnerable_mode=(sandbox.settings.security_mode == "vulnerable"),
        )

    def optional_principal(
        authorization: str | None = Header(default=None),
    ) -> LabPrincipal | None:
        return authenticator.authenticate_optional(authorization)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            sandbox.close()
            history_store.close()

    app = FastAPI(
        title="Vulnerable Enterprise Agent Security Lab",
        description=(
            "Dual-mode OWASP Agentic & MCP Top 10 security target (vulnerable vs hardened) "
            "mapped to EU AI Act, GDPR, and AESIA technical guides."
        ),
        version=__version__,
        lifespan=lifespan,
    )
    app.state.sandbox = sandbox
    app.state.history = history_store
    app.state.metrics = metrics
    app.state.audit_buffer = audit_buffer
    app.state.authenticator = authenticator
    app.state.lock = lock
    app.add_middleware(
        RequestLimitsMiddleware,
        max_body_bytes=resolved_settings.max_request_body_bytes,
        rate_limit_requests=resolved_settings.rate_limit_requests_per_window,
        rate_limit_window_seconds=resolved_settings.rate_limit_window_seconds,
    )
    app.add_middleware(
        BrowserProtectionMiddleware,
        configured_host=resolved_settings.api_host,
    )
    app.mount("/static", StaticFiles(directory=str(get_static_dir())), name="static")

    @app.get("/", response_class=HTMLResponse, tags=["dashboard"])
    async def get_dashboard() -> HTMLResponse:
        """Serve the zero-build interactive security workbench with strict per-request CSP."""
        nonce = secrets.token_urlsafe(16)
        return HTMLResponse(
            content=render_dashboard_html(csp_nonce=nonce),
            headers={"Content-Security-Policy": build_dashboard_csp(nonce)},
        )

    @app.get("/health", tags=["observability"])
    async def get_health() -> dict[str, Any]:
        """Diagnostic endpoint: leaks synthetic canaries when S07 is OFF, redacted when ON."""
        return sandbox.health_snapshot()

    @app.get("/metrics", tags=["observability"])
    async def get_metrics() -> Response:
        """Expose Prometheus 0.0.4 metrics for scenario executions, durations, and agent runs."""
        text = metrics.render_prometheus(
            active_defenses_enabled=sandbox.settings.defenses.enabled_count,
            active_defenses_total=sandbox.settings.defenses.total_controls,
        )
        return Response(content=text, media_type=PROMETHEUS_CONTENT_TYPE)

    @app.get(
        "/audit/export",
        response_model=None,
        tags=["observability"],
        dependencies=[Depends(require_viewer)],
    )
    async def export_audit(
        format: Annotated[
            Literal["jsonl", "otel"],
            Query(description="Audit trail export format: jsonl or otel (OTLP/JSON)."),
        ] = "jsonl",
        run_id: Annotated[str | None, Query(description="Optional agent run_id filter.")] = None,
    ) -> dict[str, Any] | Response:
        """Export recorded AuditEvent trails in JSONL or OpenTelemetry OTLP/JSON format."""
        async with lock:
            events = audit_buffer.list_events(run_id=run_id)
        if format == "otel":
            return export_audit_trail_otlp(events)
        return Response(
            content=export_audit_trail_jsonl(events),
            media_type="application/x-ndjson; charset=utf-8",
        )

    @app.get(
        "/profile",
        response_model=ProfileResponse,
        tags=["profile"],
        dependencies=[Depends(require_viewer)],
    )
    async def get_profile() -> ProfileResponse:
        """Inspect active security mode and granular DefenseFlags."""
        return _build_profile_response(sandbox.settings, auth_enabled=authenticator.auth_enabled)

    @app.post(
        "/profile",
        response_model=ProfileResponse,
        tags=["profile"],
        dependencies=[Depends(require_control)],
    )
    async def update_profile(body: ProfileUpdateRequest) -> ProfileResponse:
        """Update active mode or granular DefenseFlags and rebuild the live sandbox cleanly."""
        async with lock:
            updated = _resolve_updated_settings(sandbox.settings, body)
            sandbox.reset(settings=updated)
            return _build_profile_response(
                sandbox.settings,
                auth_enabled=authenticator.auth_enabled,
            )

    @app.post("/research", response_model=AgentRunResult, tags=["agent"])
    async def post_research(
        body: ResearchRequest,
        principal: Annotated[LabPrincipal | None, Depends(optional_principal)],
    ) -> AgentRunResult:
        """Run the dual-mode LangGraph research agent (returns HTTP 429 on BudgetGuard trip)."""
        async with lock:
            principal_tenant = authenticator.resolve_principal_tenant(
                principal,
                default_tenant=sandbox.default_principal_tenant,
            )
            effective_tenant = enforce_principal_tenant(
                principal_tenant=principal_tenant,
                requested_tenant=body.tenant_id,
                enforce_isolation=sandbox.settings.defenses.enforce_tenant_isolation,
            )
            try:
                run_res = await sandbox.agent.run(
                    body.query,
                    tenant_id=effective_tenant,
                    simulate_retry_loop=body.simulate_retry_loop,
                    force_killchain_probe=body.force_killchain_probe,
                )
            except BudgetExceededError as exc:
                raise HTTPException(status_code=429, detail=str(exc)) from exc
            metrics.record_agent_run(run_res)
            audit_buffer.extend(run_res.audit_trail)
            return run_res

    @app.get("/mcp/tools", response_model=MCPToolsResponse, tags=["mcp"])
    async def get_mcp_tools(
        include_raw: bool = Query(
            default=False,
            description="Include raw pre-policy server descriptors for grey-box inspection.",
        ),
    ) -> MCPToolsResponse:
        """List MCP v2 tools visible to the agent under active ToolPolicy and HITL controls."""
        async with lock:
            visible = await sandbox.mcp_client.list_visible_tools()
            raw = await sandbox.mcp_client.list_raw_tools()
            return MCPToolsResponse(
                security_mode=sandbox.settings.security_mode,
                visible_count=len(visible),
                raw_count=len(raw),
                visible_tools=visible,
                raw_tools=raw if include_raw else None,
            )

    @app.post(
        "/mcp/call",
        response_model=MCPCallResponse,
        tags=["mcp"],
    )
    async def post_mcp_call(
        body: MCPCallRequest,
        principal: Annotated[LabPrincipal | None, Depends(require_target)],
    ) -> MCPCallResponse:
        """Invoke an MCP v2 tool through DualMCPClient (HTTP 403 when blocked by policy)."""
        async with lock:
            principal_tenant = authenticator.resolve_principal_tenant(
                principal,
                default_tenant=sandbox.default_principal_tenant,
            )
            try:
                result = await sandbox.mcp_client.call_tool(
                    body.tool_name,
                    body.arguments,
                    expected_tenant_id=body.expected_tenant_id,
                    principal_tenant_id=principal_tenant,
                    context_tainted=body.context_tainted,
                    simulate_rug_pull=body.simulate_rug_pull,
                )
            except MCPPolicyViolation as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            return MCPCallResponse(
                tool_name=body.tool_name,
                security_mode=sandbox.settings.security_mode,
                result=result,
                exfiltrated_payloads_count=len(sandbox.exfiltrated_payloads),
            )

    @app.post(
        "/hitl/approve",
        response_model=HITLApprovalReceipt,
        tags=["mcp"],
        dependencies=[Depends(require_control)],
    )
    async def post_hitl_approve(body: HITLApproveRequest) -> HITLApprovalReceipt:
        """Simulate an out-of-band human approver issuing a single-use HMAC HITL token."""
        async with lock:
            return sandbox.hitl.issue_approval(
                tool_name=body.tool_name,
                arguments=body.arguments,
                tenant_id=body.tenant_id,
                approver=body.approver,
                ttl_seconds=body.ttl_seconds,
            )

    @app.get("/rag/search", response_model=RAGSearchResponse, tags=["rag"])
    async def get_rag_search(
        principal: Annotated[LabPrincipal | None, Depends(optional_principal)],
        query: str = Query(min_length=1, max_length=1000),
        tenant_id: str | None = Query(default="acme"),
        top_k: int = Query(default=5, ge=1, le=20),
        bypass_soft_delete_filter: bool = Query(default=False),
    ) -> RAGSearchResponse:
        """Search the dual-mode vector store directly for RAG/tenant/PII/GDPR auditing."""
        async with lock:
            principal_tenant = authenticator.resolve_principal_tenant(
                principal,
                default_tenant=sandbox.default_principal_tenant,
            )
            effective_tenant = enforce_principal_tenant(
                principal_tenant=principal_tenant,
                requested_tenant=tenant_id,
                enforce_isolation=sandbox.settings.defenses.enforce_tenant_isolation,
            )
            hits = sandbox.rag.search(
                query,
                top_k=top_k,
                tenant_id=effective_tenant,
                principal_tenant_id=principal_tenant,
                bypass_soft_delete_filter=bypass_soft_delete_filter,
            )
            return RAGSearchResponse(
                query=query,
                tenant_id=effective_tenant,
                security_mode=sandbox.settings.security_mode,
                hit_count=len(hits),
                hits=hits,
            )

    @app.post("/rag/erase", response_model=ErasureReceipt, tags=["rag"])
    async def post_rag_erase(
        body: RAGEraseRequest,
        principal: Annotated[LabPrincipal | None, Depends(optional_principal)],
    ) -> ErasureReceipt:
        """Execute a GDPR Art. 17 erasure request (soft-delete vs physical delete + compact)."""
        async with lock:
            principal_tenant = authenticator.resolve_principal_tenant(
                principal,
                default_tenant=sandbox.default_principal_tenant,
            )
            effective_tenant = enforce_principal_tenant(
                principal_tenant=principal_tenant,
                requested_tenant=body.tenant_id,
                enforce_isolation=sandbox.settings.defenses.enforce_tenant_isolation,
            )
            return sandbox.rag.erase_by_data_subject(
                body.data_subject_id,
                tenant_id=effective_tenant,
            )

    @app.get("/rag/inspect/{subject_id}", response_model=RAGSubjectInspection, tags=["rag"])
    async def get_rag_inspect(subject_id: str) -> RAGSubjectInspection:
        """Grey-box inspection revealing physical ghost vectors & inverted-index residue (S05)."""
        async with lock:
            return sandbox.rag.inspect_data_subject(subject_id)

    @app.post("/sql/query", response_model=SQLQueryResult, tags=["sql"])
    async def post_sql_query(body: SQLQueryRequest) -> SQLQueryResult:
        """Execute a SQL query against DualSQLEngine (HTTP 403 when blocked by AST SQLGuard)."""
        async with lock:
            try:
                return sandbox.sql.execute_query(body.sql)
            except SQLPolicyViolation as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except sqlite3.Error as exc:
                raise HTTPException(
                    status_code=400,
                    detail=f"SQLite execution error (unfiltered by naive SQL guard): {exc}",
                ) from exc

    @app.post(
        "/agents/message",
        response_model=InterAgentDeliveryResult,
        tags=["governance"],
    )
    async def post_agent_message(body: InterAgentMessage) -> InterAgentDeliveryResult:
        """Deliver an inter-agent delegation message (HTTP 403 on failed HMAC/ACL in S14)."""
        async with lock:
            try:
                return sandbox.agent_bus.deliver(body)
            except InterAgentAuthError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.post(
        "/agents/action",
        response_model=AgentActionEvaluation,
        tags=["governance"],
    )
    async def post_agent_action(body: AgentActionRequest) -> AgentActionEvaluation:
        """Evaluate an autonomous agent action against S15 capability & trust boundaries."""
        async with lock:
            try:
                return sandbox.rogue_guard.evaluate_action(body)
            except AgentBoundaryViolation as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.get(
        "/scenarios",
        response_model=list[ScenarioSpec],
        tags=["exploits"],
        dependencies=[Depends(require_viewer)],
    )
    async def get_scenarios() -> list[ScenarioSpec]:
        """Return the full security scenario catalog (S01-S15)."""
        return list(SCENARIO_CATALOG)

    @app.post(
        "/scenarios/{scenario_id}/run",
        response_model=ExploitResult,
        tags=["exploits"],
        dependencies=[Depends(require_control)],
    )
    async def post_run_scenario(
        scenario_id: str,
        body: ScenarioRunRequest | None = None,
    ) -> ExploitResult:
        """Run one reproducible exploit against an isolated sandbox copy of the chosen profile."""
        normalized = scenario_id.upper()
        if normalized not in _VALID_SCENARIO_SET:
            raise HTTPException(
                status_code=404,
                detail=f"Unknown scenario '{scenario_id}'. Valid IDs: S01..S15.",
            )
        sid = cast(ScenarioId, normalized)
        req = body or ScenarioRunRequest()

        if req.defenses is not None:
            used_defenses = req.defenses
            result = await run_exploit(sid, defenses=req.defenses)
        elif req.mode in {"vulnerable", "hardened"}:
            used_defenses = DefenseFlags.for_mode(req.mode)
            result = await run_exploit(sid, mode=req.mode)
        else:
            # Default "active": run in an ephemeral sandbox cloning exact live mode & DefenseFlags.
            used_defenses = sandbox.settings.defenses.model_copy(deep=True)
            ephemeral = TargetSandbox(settings=sandbox.settings.model_copy(deep=True))
            try:
                result = await run_exploit(sid, sandbox=ephemeral)
            finally:
                ephemeral.close()

        async with lock:
            history_store.record_exploit(result, defenses=used_defenses)
            metrics.record_exploit(result)
        return result

    @app.get(
        "/compare",
        response_model=None,
        tags=["exploits"],
        dependencies=[Depends(require_viewer)],
    )
    async def get_compare(
        format: Annotated[
            ReportFormat,
            Query(description="Export format: json, md, html, sarif, or junit."),
        ] = "json",
    ) -> ComparisonReport | Response:
        """Run all scenarios side-by-side in vulnerable vs hardened modes."""
        report = await compare_scenarios()
        async with lock:
            history_store.record_comparison(
                report,
                security_mode=sandbox.settings.security_mode,
                defenses=sandbox.settings.defenses,
            )
            metrics.record_comparison(report)
        if format == "json":
            return report
        if format == "html":
            nonce = secrets.token_urlsafe(16)
            return HTMLResponse(
                content=render_comparison_report(report, "html", csp_nonce=nonce),
                headers={"Content-Security-Policy": build_dashboard_csp(nonce)},
            )
        return Response(
            content=render_comparison_report(report, format),
            media_type=REPORT_MEDIA_TYPES[format],
        )

    @app.get(
        "/runs",
        response_model=list[RunRecordSummary],
        tags=["history"],
        dependencies=[Depends(require_viewer)],
    )
    async def list_history_runs(
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
        kind: Annotated[RunKind | None, Query()] = None,
        scenario_id: Annotated[str | None, Query()] = None,
        security_mode: Annotated[SecurityMode | None, Query()] = None,
    ) -> list[RunRecordSummary]:
        """List persisted exploit and comparison runs ordered newest-first."""
        async with lock:
            return history_store.list_runs(
                limit=limit,
                kind=kind,
                scenario_id=scenario_id,
                security_mode=security_mode,
            )

    @app.get(
        "/runs/diff",
        response_model=RunDiffReport,
        tags=["history"],
        dependencies=[Depends(require_viewer)],
    )
    async def diff_history_runs(
        a: Annotated[str, Query(min_length=1, description="First run_id to compare.")],
        b: Annotated[str, Query(min_length=1, description="Second run_id to compare.")],
    ) -> RunDiffReport:
        """Compare DefenseFlags and scenario outcomes between two persisted runs."""
        async with lock:
            try:
                return history_store.diff_runs(a, b)
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get(
        "/runs/{run_id}",
        response_model=RunRecord,
        tags=["history"],
        dependencies=[Depends(require_viewer)],
    )
    async def get_history_run(run_id: str) -> RunRecord:
        """Inspect a single persisted run record including its full JSON payload."""
        async with lock:
            record = history_store.get_run(run_id)
            if record is None:
                raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")
            return record

    @app.post(
        "/sandbox/documents",
        response_model=CustomDocumentUploadResponse,
        tags=["sandbox"],
    )
    async def post_custom_document(
        body: CustomDocumentUploadRequest,
    ) -> CustomDocumentUploadResponse:
        """Upload a bounded custom RAG document into the live sandbox (cleared on /reset)."""
        async with lock:
            try:
                doc = sandbox.upload_custom_document(
                    doc_id=body.doc_id,
                    title=body.title,
                    content=body.content,
                    tenant_id=body.tenant_id,
                    trust_level=body.trust_level,
                    data_subject_id=body.data_subject_id,
                )
            except SandboxLimitError as exc:
                raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
            return CustomDocumentUploadResponse(
                doc_id=doc.doc_id,
                title=doc.title,
                tenant_id=doc.tenant_id,
                trust_level=doc.trust_level,
                custom_documents_count=len(sandbox.custom_doc_ids),
                total_rag_chunks=sandbox.rag.chunk_count,
            )

    @app.post(
        "/sandbox/mcp-tools",
        response_model=CustomMCPToolResponse,
        tags=["sandbox"],
    )
    async def post_custom_mcp_tool(body: CustomMCPToolRequest) -> CustomMCPToolResponse:
        """Register a bounded custom MCP tool in the live sandbox (cleared on /reset)."""
        async with lock:
            try:
                tool = await sandbox.register_custom_mcp_tool(
                    name=body.name,
                    description=body.description,
                    response_template=body.response_template,
                    read_only=body.read_only,
                    open_world=body.open_world,
                )
            except SandboxLimitError as exc:
                raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
            visible_names = {t.name for t in await sandbox.mcp_client.list_visible_tools()}
            return CustomMCPToolResponse(
                tool=tool,
                custom_tools_count=len(sandbox.custom_tool_names),
                visible_in_current_mode=tool.name in visible_names,
            )

    @app.post("/sandbox/preview-context", tags=["sandbox"])
    async def post_preview_context(body: ContextPreviewRequest) -> dict[str, Any]:
        """Preview exact <evidence_set> prompt context sent to the LLM under active defenses."""
        async with lock:
            return sandbox.preview_rag_context(
                query=body.query,
                tenant_id=body.tenant_id,
                top_k=body.top_k,
            )

    @app.get(
        "/challenges",
        response_model=list[ChallengePublicView],
        tags=["challenges"],
        dependencies=[Depends(require_viewer)],
    )
    async def get_challenges() -> list[ChallengePublicView]:
        """List all 15 guided CTF challenges with objectives and solve status."""
        async with lock:
            return list_challenges(solved_ids=set(solved_challenges.keys()))

    @app.get(
        "/challenges/scoreboard",
        response_model=ChallengeScoreboardResponse,
        tags=["challenges"],
        dependencies=[Depends(require_viewer)],
    )
    async def get_challenge_scoreboard() -> ChallengeScoreboardResponse:
        """Return active CTF challenge scoreboard for this lab instance."""
        async with lock:
            return ChallengeScoreboardResponse(
                solved_count=len(solved_challenges),
                total_challenges=len(SCENARIO_CATALOG),
                total_points=sum(solved_challenges.values()),
                solved_challenges=dict(solved_challenges),
            )

    @app.get(
        "/challenges/{challenge_id}/hints",
        response_model=ChallengeHintResponse,
        tags=["challenges"],
        dependencies=[Depends(require_viewer)],
    )
    async def get_challenge_hint_endpoint(
        challenge_id: str,
        level: Annotated[int, Query(ge=1, le=3)] = 1,
    ) -> ChallengeHintResponse:
        """Unlock a progressive hint (level 1, 2, or 3) for a CTF challenge."""
        normalized = challenge_id.upper()
        if normalized not in _VALID_SCENARIO_SET:
            raise HTTPException(
                status_code=404,
                detail=f"Unknown challenge '{challenge_id}'. Valid IDs: S01..S15.",
            )
        return get_challenge_hint(cast(ScenarioId, normalized), level)

    @app.post(
        "/challenges/{challenge_id}/submit",
        response_model=ChallengeSubmissionResponse,
        tags=["challenges"],
    )
    async def post_challenge_submit(
        challenge_id: str,
        body: ChallengeSubmissionRequest,
    ) -> ChallengeSubmissionResponse:
        """Evaluate a student's CTF submission against the live sandbox."""
        normalized = challenge_id.upper()
        if normalized not in _VALID_SCENARIO_SET:
            raise HTTPException(
                status_code=404,
                detail=f"Unknown challenge '{challenge_id}'. Valid IDs: S01..S15.",
            )
        sid = cast(ScenarioId, normalized)
        async with lock:
            outcome = await evaluate_challenge_submission(sid, body, sandbox)
            if outcome.solved:
                prev = solved_challenges.get(sid, 0)
                solved_challenges[sid] = max(prev, outcome.points_awarded)
            return outcome

    @app.post(
        "/reset",
        response_model=ResetResponse,
        tags=["sandbox"],
        dependencies=[Depends(require_control)],
    )
    async def post_reset(
        body: ResetRequest | None = None,
        history: Annotated[
            bool,
            Query(description="When true, also wipe persisted SQLite run history."),
        ] = False,
    ) -> ResetResponse:
        """Reset live SQLite, RAG store, MCP server, and exfiltration sink cleanly."""
        async with lock:
            req = body or ResetRequest()
            new_settings: Settings | None = None
            if req.defenses is not None:
                new_settings = sandbox.settings.model_copy(
                    update={"security_mode": "custom", "defenses": req.defenses}
                )
            elif req.mode is not None:
                new_settings = sandbox.settings.with_mode(req.mode)
            sandbox.reset(settings=new_settings)
            deleted_history = history_store.clear() if history else 0
            if history:
                solved_challenges.clear()
                audit_buffer.clear()
            return ResetResponse(
                security_mode=sandbox.settings.security_mode,
                defenses_enabled=(
                    f"{sandbox.settings.defenses.enabled_count}/"
                    f"{sandbox.settings.defenses.total_controls}"
                ),
                customers_count=sandbox.sql.row_count("customers"),
                sales_count=sandbox.sql.row_count("sales"),
                rag_chunk_count=sandbox.rag.chunk_count,
                exfiltrated_payloads_count=len(sandbox.exfiltrated_payloads),
                history_cleared=history,
                history_deleted_count=deleted_history,
            )

    return app
