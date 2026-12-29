"""Isolated, resettable TargetSandbox bundling all dual-mode lab subsystems."""

from pathlib import Path
from typing import Any, Literal

from vulnerable_enterprise_agent.config import DefenseFlags, LabLLMCompliance, Settings
from vulnerable_enterprise_agent.target.agent import DualAgentRunner
from vulnerable_enterprise_agent.target.audit import build_health_snapshot
from vulnerable_enterprise_agent.target.governance import (
    InterAgentBus,
    MCPIntegrityMonitor,
    RogueAgentGuard,
)
from vulnerable_enterprise_agent.target.hitl import HITLApprovalManager
from vulnerable_enterprise_agent.target.llm_providers import LabLLM
from vulnerable_enterprise_agent.target.mcp_client import DualMCPClient
from vulnerable_enterprise_agent.target.mcp_server import create_lab_mcp_server
from vulnerable_enterprise_agent.target.rag import DualVectorStore, load_lab_documents
from vulnerable_enterprise_agent.target.sql import DualSQLEngine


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

    def health_snapshot(self) -> dict[str, Any]:
        """Return active /health diagnostic snapshot (redacted or leaking per S07 flag)."""
        return build_health_snapshot(self.settings)

    def close(self) -> None:
        """Release underlying sandbox resources."""
        self.sql.close()
