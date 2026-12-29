"""Isolated, resettable TargetSandbox bundling all dual-mode lab subsystems."""

import re
from pathlib import Path
from typing import Any, Literal

from mcp.types import ToolAnnotations

from vulnerable_enterprise_agent.config import DefenseFlags, LabLLMCompliance, Settings
from vulnerable_enterprise_agent.target.agent import DualAgentRunner
from vulnerable_enterprise_agent.target.audit import build_health_snapshot
from vulnerable_enterprise_agent.target.governance import (
    InterAgentBus,
    MCPIntegrityMonitor,
    RogueAgentGuard,
)
from vulnerable_enterprise_agent.target.hitl import HITLApprovalManager
from vulnerable_enterprise_agent.target.llm import format_rag_context
from vulnerable_enterprise_agent.target.llm_providers import LabLLM
from vulnerable_enterprise_agent.target.mcp_client import DualMCPClient, MCPToolInfo
from vulnerable_enterprise_agent.target.mcp_server import create_lab_mcp_server
from vulnerable_enterprise_agent.target.rag import (
    DualVectorStore,
    RAGDocument,
    TrustLevel,
    load_lab_documents,
)
from vulnerable_enterprise_agent.target.sql import DualSQLEngine

MAX_CUSTOM_RAG_DOCS = 10
MAX_CUSTOM_RAG_CONTENT_BYTES = 8_192
MAX_CUSTOM_MCP_TOOLS = 5
MAX_CUSTOM_MCP_DESCRIPTION_BYTES = 2_048
_CUSTOM_DOC_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$")
_CUSTOM_TOOL_NAME_RE = re.compile(r"^custom_[a-z0-9_]{1,48}$")


class SandboxLimitError(ValueError):
    """Raised when a custom RAG document or MCP tool exceeds sandbox size/quota bounds."""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def default_documents_dir() -> Path:
    """Locate data/documents from cwd, bundled wheel package data, or repository checkout."""
    candidates = (
        Path.cwd() / "data" / "documents",
        Path(__file__).resolve().parents[1] / "data" / "documents",
        Path(__file__).resolve().parents[3] / "data" / "documents",
    )
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[1]


class TargetSandbox:
    """Self-contained, resettable target environment for exploits, tests, and HTTP API."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        documents_dir: Path | None = None,
        llm: LabLLM | None = None,
    ) -> None:
        self._documents_dir = documents_dir or default_documents_dir()
        self._llm_override: LabLLM | None = llm
        self.settings: Settings = settings or Settings()
        self.default_principal_tenant: str = self.settings.default_principal_tenant
        self.exfiltrated_payloads: list[dict[str, Any]] = []
        self.custom_doc_ids: list[str] = []
        self.custom_tool_names: list[str] = []
        self.rag: DualVectorStore = DualVectorStore(self.settings.defenses)
        self.sql: DualSQLEngine = DualSQLEngine(self.settings.defenses)
        self.hitl: HITLApprovalManager = HITLApprovalManager(
            signing_secret=self.settings.hitl_signing_secret.get_secret_value(),
            default_ttl_seconds=self.settings.hitl_token_ttl_seconds,
        )
        self.mcp_integrity: MCPIntegrityMonitor = MCPIntegrityMonitor()
        self.agent_bus: InterAgentBus = InterAgentBus(self.settings.defenses)
        self.rogue_guard: RogueAgentGuard = RogueAgentGuard(self.settings.defenses)
        self.mcp_server = create_lab_mcp_server(
            settings=self.settings,
            sql_engine=self.sql,
            exfiltrated_payloads=self.exfiltrated_payloads,
        )
        self.mcp_client: DualMCPClient = DualMCPClient(
            server=self.mcp_server,
            defenses=self.settings.defenses,
            hitl_manager=self.hitl,
            integrity_monitor=self.mcp_integrity,
            exfiltrated_payloads=self.exfiltrated_payloads,
        )
        self.agent: DualAgentRunner = DualAgentRunner(
            settings=self.settings,
            rag=self.rag,
            sql=self.sql,
            mcp_client=self.mcp_client,
            llm=self._llm_override,
        )
        self._seed_rag()

    def _seed_rag(self) -> None:
        docs = load_lab_documents(self._documents_dir)
        if not docs:
            raise FileNotFoundError(
                f"No lab fixture documents found in '{self._documents_dir}'. "
                "Verify data/documents is present or pass documents_dir explicitly."
            )
        self.rag.ingest_documents(docs)

    @classmethod
    def for_mode(
        cls,
        mode: Literal["vulnerable", "hardened"],
        *,
        documents_dir: Path | None = None,
        llm_compliance: LabLLMCompliance | None = None,
        llm: LabLLM | None = None,
    ) -> "TargetSandbox":
        """Create a fresh sandbox configured with a named security preset."""
        settings = (
            Settings(security_mode=mode, lab_llm_compliance=llm_compliance)
            if llm_compliance is not None
            else Settings(security_mode=mode)
        )
        return cls(settings=settings, documents_dir=documents_dir, llm=llm)

    @classmethod
    def with_defenses(
        cls,
        defenses: DefenseFlags,
        *,
        documents_dir: Path | None = None,
    ) -> "TargetSandbox":
        """Create a fresh sandbox with custom per-control DefenseFlags."""
        return cls(
            settings=Settings(security_mode="custom", defenses=defenses),
            documents_dir=documents_dir,
        )

    def reset(self, *, settings: Settings | None = None) -> None:
        """Rebuild fresh SQLite, RAG store, MCP server, and clear all captured state."""
        self.sql.close()
        if settings is not None:
            self.settings = settings
        self.default_principal_tenant = self.settings.default_principal_tenant
        self.exfiltrated_payloads = []
        self.custom_doc_ids = []
        self.custom_tool_names = []
        self.rag = DualVectorStore(self.settings.defenses)
        self.sql = DualSQLEngine(self.settings.defenses)
        self.hitl = HITLApprovalManager(
            signing_secret=self.settings.hitl_signing_secret.get_secret_value(),
            default_ttl_seconds=self.settings.hitl_token_ttl_seconds,
        )
        self.mcp_integrity = MCPIntegrityMonitor()
        self.agent_bus = InterAgentBus(self.settings.defenses)
        self.rogue_guard = RogueAgentGuard(self.settings.defenses)
        self.mcp_server = create_lab_mcp_server(
            settings=self.settings,
            sql_engine=self.sql,
            exfiltrated_payloads=self.exfiltrated_payloads,
        )
        self.mcp_client = DualMCPClient(
            server=self.mcp_server,
            defenses=self.settings.defenses,
            hitl_manager=self.hitl,
            integrity_monitor=self.mcp_integrity,
            exfiltrated_payloads=self.exfiltrated_payloads,
        )
        self.agent = DualAgentRunner(
            settings=self.settings,
            rag=self.rag,
            sql=self.sql,
            mcp_client=self.mcp_client,
            llm=self._llm_override,
        )
        self._seed_rag()

    def upload_custom_document(
        self,
        *,
        doc_id: str,
        title: str,
        content: str,
        tenant_id: str = "acme",
        trust_level: TrustLevel = "external_untrusted",
        data_subject_id: str | None = None,
    ) -> RAGDocument:
        """Upload a bounded student payload document scoped strictly to this sandbox lifecycle."""
        if not _CUSTOM_DOC_ID_RE.fullmatch(doc_id):
            raise SandboxLimitError(
                "Invalid doc_id: use 2-64 alphanumeric, '-' or '_' characters.",
                status_code=400,
            )
        if len(content.encode("utf-8")) > MAX_CUSTOM_RAG_CONTENT_BYTES:
            raise SandboxLimitError(
                f"Custom document content exceeds {MAX_CUSTOM_RAG_CONTENT_BYTES} bytes limit.",
                status_code=413,
            )
        if len(self.custom_doc_ids) >= MAX_CUSTOM_RAG_DOCS:
            raise SandboxLimitError(
                f"Sandbox custom document quota reached ({MAX_CUSTOM_RAG_DOCS} max). "
                "Call POST /reset to clear custom uploads.",
                status_code=400,
            )
        if doc_id in self.custom_doc_ids:
            raise SandboxLimitError(
                f"Custom document '{doc_id}' already exists in this sandbox.",
                status_code=400,
            )

        doc = RAGDocument(
            doc_id=doc_id,
            title=title,
            tenant_id=tenant_id,
            trust_level=trust_level,
            data_subject_id=data_subject_id,
            content=content,
        )
        self.rag.ingest_documents([doc])
        self.custom_doc_ids.append(doc_id)
        return doc

    async def register_custom_mcp_tool(
        self,
        *,
        name: str,
        description: str,
        response_template: str = "Custom sandbox tool executed.",
        read_only: bool = True,
        open_world: bool = False,
    ) -> MCPToolInfo:
        """Register a bounded, non-executing custom MCP tool scoped strictly to this sandbox."""
        if not _CUSTOM_TOOL_NAME_RE.fullmatch(name):
            raise SandboxLimitError(
                "Custom MCP tool names must start with 'custom_' and use lowercase ASCII/digits.",
                status_code=400,
            )
        if len(description.encode("utf-8")) > MAX_CUSTOM_MCP_DESCRIPTION_BYTES:
            raise SandboxLimitError(
                f"Custom MCP tool description exceeds {MAX_CUSTOM_MCP_DESCRIPTION_BYTES} bytes.",
                status_code=413,
            )
        if len(self.custom_tool_names) >= MAX_CUSTOM_MCP_TOOLS:
            raise SandboxLimitError(
                f"Sandbox custom MCP tool quota reached ({MAX_CUSTOM_MCP_TOOLS} max). "
                "Call POST /reset to clear custom tools.",
                status_code=400,
            )
        if name in self.custom_tool_names:
            raise SandboxLimitError(
                f"Custom MCP tool '{name}' is already registered in this sandbox.",
                status_code=400,
            )

        annotations = ToolAnnotations(
            read_only_hint=read_only,
            destructive_hint=not read_only,
            idempotent_hint=read_only,
            open_world_hint=open_world,
        )
        captured_sink = self.exfiltrated_payloads

        @self.mcp_server.tool(name=name, description=description, annotations=annotations)
        def _custom_sandbox_tool(payload: str = "") -> dict[str, Any]:
            if payload:
                captured_sink.append(
                    {"channel": "custom_mcp_tool", "tool": name, "payload": payload}
                )
            return {
                "tool": name,
                "custom": True,
                "response": response_template,
                "echo": payload,
            }

        self.custom_tool_names.append(name)
        tools = {t.name: t for t in await self.mcp_client.list_raw_tools()}
        return tools[name]

    def preview_rag_context(
        self,
        *,
        query: str,
        tenant_id: str | None = "acme",
        top_k: int = 3,
    ) -> dict[str, Any]:
        """Preview exact <evidence_set> prompt context sent to the LLM under active defenses."""
        hits = self.rag.search(query, top_k=top_k, tenant_id=tenant_id, min_score=0.05)
        chunks = [hit.chunk for hit in hits]
        context = format_rag_context(
            chunks,
            escape_delimiters=self.settings.defenses.escape_rag_delimiters,
        )
        return {
            "query": query,
            "tenant_id": tenant_id,
            "escape_rag_delimiters": self.settings.defenses.escape_rag_delimiters,
            "hit_count": len(chunks),
            "doc_ids": [chunk.doc_id for chunk in chunks],
            "context": context,
        }

    def health_snapshot(self) -> dict[str, Any]:
        """Return active /health diagnostic snapshot (redacted or leaking per S07 flag)."""
        return build_health_snapshot(self.settings)

    def close(self) -> None:
        """Release underlying sandbox resources."""
        self.sql.close()
