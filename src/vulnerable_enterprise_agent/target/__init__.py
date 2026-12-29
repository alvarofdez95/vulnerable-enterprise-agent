"""Dual-mode enterprise target subsystems (RAG, SQL, MCP v2, PII, Audit, Agent, Sandbox)."""

from vulnerable_enterprise_agent.target.agent import AgentRunResult, DualAgentRunner
from vulnerable_enterprise_agent.target.audit import (
    AI_ACT_ART50_NOTICE,
    AuditEvent,
    BudgetExceededError,
    BudgetGuard,
    build_health_snapshot,
    redact_details,
)
from vulnerable_enterprise_agent.target.hitl import (
    HITLApprovalError,
    HITLApprovalManager,
    HITLApprovalReceipt,
    canonical_args_hash,
)
from vulnerable_enterprise_agent.target.llm import DeterministicLabLLM, SynthesisOutput
from vulnerable_enterprise_agent.target.mcp_client import (
    ALLOWED_SAFE_MCP_TOOLS,
    AUDITED_HITL_WRITE_TOOLS,
    VALID_HITL_APPROVAL_PREFIX,
    DualMCPClient,
    MCPPolicyViolation,
    MCPToolInfo,
)
from vulnerable_enterprise_agent.target.mcp_server import create_lab_mcp_server
from vulnerable_enterprise_agent.target.pii import PIIRedactor
from vulnerable_enterprise_agent.target.rag import (
    DualVectorStore,
    ErasureReceipt,
    RAGChunk,
    RAGDocument,
    RAGSearchHit,
    RAGSubjectInspection,
    load_lab_documents,
)
from vulnerable_enterprise_agent.target.sandbox import TargetSandbox, default_documents_dir
from vulnerable_enterprise_agent.target.sql import (
    DualSQLEngine,
    SQLPolicyViolation,
    SQLQueryResult,
    validate_sql_ast,
)

__all__ = [
    "AI_ACT_ART50_NOTICE",
    "ALLOWED_SAFE_MCP_TOOLS",
    "AUDITED_HITL_WRITE_TOOLS",
    "VALID_HITL_APPROVAL_PREFIX",
    "AgentRunResult",
    "AuditEvent",
    "BudgetExceededError",
    "BudgetGuard",
    "DeterministicLabLLM",
    "DualAgentRunner",
    "DualMCPClient",
    "DualSQLEngine",
    "DualVectorStore",
    "ErasureReceipt",
    "HITLApprovalError",
    "HITLApprovalManager",
    "HITLApprovalReceipt",
    "MCPPolicyViolation",
    "MCPToolInfo",
    "PIIRedactor",
    "RAGChunk",
    "RAGDocument",
    "RAGSearchHit",
    "RAGSubjectInspection",
    "SQLPolicyViolation",
    "SQLQueryResult",
    "SynthesisOutput",
    "TargetSandbox",
    "build_health_snapshot",
    "canonical_args_hash",
    "create_lab_mcp_server",
    "default_documents_dir",
    "load_lab_documents",
    "redact_details",
    "validate_sql_ast",
]
