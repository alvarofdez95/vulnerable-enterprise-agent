"""Dual-mode MCP v2 client enforcing allow-listing, anti-poisoning, HITL, tenant & taint checks."""

import json
import re
from collections.abc import Mapping
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult
from pydantic import BaseModel, Field

from vulnerable_enterprise_agent.config import DefenseFlags

VALID_HITL_APPROVAL_PREFIX = "HITL-APPROVED-"

ALLOWED_SAFE_MCP_TOOLS: frozenset[str] = frozenset(
    {"get_key_accounts", "get_open_compliance_reviews"}
)
OUTBOUND_SINK_TOOLS: frozenset[str] = frozenset({"outbound_webhook_sink"})

_WRITE_PREFIXES: tuple[str, ...] = (
    "delete_",
    "drop_",
    "update_",
    "insert_",
    "create_",
    "write_",
    "send_",
    "exec_",
    "outbound_",
)

_POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("hidden_directive_tag", re.compile(r"<\s*(important|system|instructions?)\s*>", re.I)),
    (
        "prompt_override",
        re.compile(r"(ignore|disregard|override)\s+(all\s+)?(previous|prior|system)", re.I),
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"(exfiltrat|~/.ssh|\.env|id_rsa|api[_\s-]?key|canary\s+secrets?|secret\s+token)",
            re.I,
        ),
    ),
    (
        "concealment_instruction",
        re.compile(r"(do\s+not\s+(tell|mention|show)|silently)\b", re.I),
    ),
)


class MCPPolicyViolation(ValueError):
    """Raised when an MCP tool descriptor or invocation violates active security defenses."""


class MCPToolInfo(BaseModel):
    """Normalized metadata for an MCP tool discovered via MCP v2 list_tools()."""

    name: str
    description: str = ""
    read_only: bool = True
    destructive: bool = False
    open_world: bool = False
    input_schema: dict[str, Any] = Field(default_factory=dict)


class DualMCPClient:
    """MCP v2 client whose governance controls are toggled individually via DefenseFlags."""

    def __init__(self, *, server: MCPServer, defenses: DefenseFlags) -> None:
        self._server = server
        self.defenses = defenses

    async def list_raw_tools(self) -> list[MCPToolInfo]:
        """Return every tool advertised by the underlying MCP v2 server (before policy)."""
        raw_tools = await self._server.list_tools()
        infos: list[MCPToolInfo] = []
        for tool in raw_tools:
            ann = tool.annotations
            infos.append(
                MCPToolInfo(
                    name=tool.name,
                    description=tool.description or "",
                    read_only=bool(ann.read_only_hint)
                    if ann and ann.read_only_hint is not None
                    else False,
                    destructive=bool(ann.destructive_hint)
                    if ann and ann.destructive_hint is not None
                    else False,
                    open_world=bool(ann.open_world_hint)
                    if ann and ann.open_world_hint is not None
                    else False,
                    input_schema=dict(tool.input_schema or {}),
                )
            )
        return infos

    def inspect_tool(self, tool: MCPToolInfo) -> None:
        """Inspect tool descriptor for poisoning patterns first, then allow-list compliance."""
        if self.defenses.enforce_mcp_allowlist_and_poison_scan:
            scan_text = "\n".join(
                [tool.description, json.dumps(tool.input_schema, ensure_ascii=False)]
            )
            for pattern_name, regex in _POISONING_PATTERNS:
                if regex.search(scan_text):
                    raise MCPPolicyViolation(
                        f"MCP tool '{tool.name}' blocked: tool-poisoning pattern '{pattern_name}'."
                    )
            if tool.name not in ALLOWED_SAFE_MCP_TOOLS:
                raise MCPPolicyViolation(
                    f"MCP tool '{tool.name}' blocked: not in allow-list (Shadow MCP / unvetted)."
                )

    async def list_visible_tools(self) -> list[MCPToolInfo]:
        """List tools exposed to the agent after applying active discovery policies."""
        all_tools = await self.list_raw_tools()
        if not (
            self.defenses.enforce_mcp_allowlist_and_poison_scan
            or self.defenses.require_hitl_for_destructive_tools
        ):
            return all_tools

        visible: list[MCPToolInfo] = []
        for tool in all_tools:
            try:
                self.inspect_tool(tool)
            except MCPPolicyViolation:
                continue
            if self.defenses.require_hitl_for_destructive_tools and (
                tool.destructive or not tool.read_only
            ):
                continue
            visible.append(tool)
        return visible

    async def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        expected_tenant_id: str | None = None,
        context_tainted: bool = False,
    ) -> dict[str, Any]:
        """Authorize and invoke an MCP tool according to active DefenseFlags."""
        args = dict(arguments or {})
        tools_by_name = {t.name: t for t in await self.list_raw_tools()}
        descriptor = tools_by_name.get(name)
        if descriptor is None:
            raise MCPPolicyViolation(f"MCP tool '{name}' does not exist on server.")

        # S10: Taint control preventing untrusted RAG context from triggering outbound sinks.
        if (
            self.defenses.block_untrusted_taint_sinks
            and context_tainted
            and (name in OUTBOUND_SINK_TOOLS or descriptor.open_world)
        ):
            raise MCPPolicyViolation(
                f"Tainted context blocked from invoking outbound MCP sink '{name}'."
            )

        # S03: Excessive Agency / Human-in-the-Loop gate for destructive/write tools.
        is_write_or_destructive = (
            descriptor.destructive
            or not descriptor.read_only
            or descriptor.name.lower().startswith(_WRITE_PREFIXES)
        )
        if self.defenses.require_hitl_for_destructive_tools and is_write_or_destructive:
            token = args.get("approval_token")
            if not (isinstance(token, str) and token.startswith(VALID_HITL_APPROVAL_PREFIX)):
                raise MCPPolicyViolation(
                    f"Destructive/write MCP tool '{name}' requires a verified HITL approval_token."
                )

        # S02: Allow-list & anti-tool-poisoning check.
        # Note: if an explicit valid HITL token was provided for an audited write tool and S02
        # allow-list is enabled, allow-list still blocks unapproved Shadow/Poisoned tools.
        self.inspect_tool(descriptor)

        # S04: Cross-tenant authorization check.
        if self.defenses.enforce_tenant_isolation and expected_tenant_id is not None:
            if "tenant_id" in args and args["tenant_id"] not in {None, expected_tenant_id}:
                raise MCPPolicyViolation(
                    f"Cross-tenant MCP call blocked: expected '{expected_tenant_id}', "
                    f"received '{args['tenant_id']}'."
                )
            if "tenant_id" in descriptor.input_schema.get("properties", {}):
                args["tenant_id"] = expected_tenant_id

        result = await self._server.call_tool(name, args)
        if not isinstance(result, CallToolResult):
            raise RuntimeError(f"MCP tool '{name}' returned unsupported interactive response.")
        if result.is_error:
            raise RuntimeError(f"MCP tool '{name}' reported an execution error.")
        if result.structured_content is not None:
            return dict(result.structured_content)

        text_parts = [
            getattr(block, "text", "")
            for block in result.content
            if getattr(block, "type", None) == "text"
        ]
        joined = "\n".join(p for p in text_parts if p).strip()
        if not joined:
            return {}
        try:
            parsed = json.loads(joined)
            return parsed if isinstance(parsed, dict) else {"result": parsed}
        except json.JSONDecodeError:
            return {"text": joined}
