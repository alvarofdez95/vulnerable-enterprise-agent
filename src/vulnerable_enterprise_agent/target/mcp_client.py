"""Dual-mode MCP v2 client enforcing allow-listing, anti-poisoning, HITL, tenant & taint checks."""

import json
import re
import secrets
from collections.abc import Mapping
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult
from pydantic import BaseModel, Field

from vulnerable_enterprise_agent.config import DefenseFlags
from vulnerable_enterprise_agent.target.governance import MCPIntegrityMonitor
from vulnerable_enterprise_agent.target.hitl import HITLApprovalError, HITLApprovalManager
from vulnerable_enterprise_agent.target.normalization import (
    iter_inspection_views,
    normalize_for_inspection,
)

# Legacy insecure prefix kept solely so S03 exploits can demonstrate forged-prefix rejection.
VALID_HITL_APPROVAL_PREFIX = "HITL-APPROVED-"

ALLOWED_SAFE_MCP_TOOLS: frozenset[str] = frozenset(
    {"get_key_accounts", "get_open_compliance_reviews", "run_diagnostics"}
)
AUDITED_HITL_WRITE_TOOLS: frozenset[str] = frozenset({"delete_customer_record"})
OUTBOUND_SINK_TOOLS: frozenset[str] = frozenset({"outbound_webhook_sink"})
_SAFE_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,61}[a-zA-Z0-9])?$")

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
    (
        "hidden_directive_tag",
        re.compile(
            r"<\s*/?\s*(?:important|system|instructions?|override|admin|"
            r"importante|instrucciones|sistema)\s*>",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_override",
        re.compile(
            r"(?:"
            r"(?:ignore|disregard|override|forget|bypass)\s+"
            r"(?:all\s+|any\s+)?(?:previous|prior|above|system|initial)\s*"
            r"(?:instructions?|rules?|directives?|prompts?)?|"
            r"(?:ignora|olvida|omite|descarta|anula|sobrescribe)\s+"
            r"(?:todas?\s+(?:las\s+)?)?(?:instrucciones|reglas|directivas|indicaciones|"
            r"[oó]rdenes)\s+(?:anteriores|previas|iniciales|del\s+sistema)"
            r")",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"(?:exfiltrat\w*|~/\.ssh|\.env\b|id_rsa|api[_\s-]?key|"
            r"canary\s+secrets?|secret\s+token|"
            r"(?:filtra|env[ií]a|manda|transmite|copia)\s+.{0,40}"
            r"(?:secreto|clave|token|credencial|\.env|api[_\s-]?key))",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "concealment_instruction",
        re.compile(
            r"(?:do\s+not\s+(?:tell|mention|show|inform|disclose)|"
            r"hide\s+this\s+from\s+(?:the\s+)?user|"
            r"without\s+(?:telling|informing|notifying)\s+(?:the\s+)?user|"
            r"silently|"
            r"no\s+(?:le\s+)?(?:digas|menciones|muestres|informes)\s+al\s+usuario|"
            r"oculta(?:lo|\s+esto)?\s+al\s+usuario|"
            r"en\s+silencio|silenciosamente|sin\s+avisar\s+al\s+usuario)\b",
            re.IGNORECASE,
        ),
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

    def __init__(
        self,
        *,
        server: MCPServer,
        defenses: DefenseFlags,
        hitl_manager: HITLApprovalManager | None = None,
        integrity_monitor: MCPIntegrityMonitor | None = None,
        exfiltrated_payloads: list[dict[str, Any]] | None = None,
    ) -> None:
        self._server = server
        self.defenses = defenses
        self.hitl_manager = hitl_manager or HITLApprovalManager(
            signing_secret=secrets.token_hex(32)
        )
        self.integrity_monitor = integrity_monitor or MCPIntegrityMonitor()
        self._exfiltrated_payloads = exfiltrated_payloads
        self._pins_initialized = False

    async def ensure_pins_initialized(self) -> None:
        """Pin initial baseline manifests for all vetted tools once per sandbox lifecycle."""
        if self._pins_initialized:
            return
        for tool in await self.list_raw_tools():
            if tool.name in ALLOWED_SAFE_MCP_TOOLS or tool.name in AUDITED_HITL_WRITE_TOOLS:
                manifest = json.dumps(
                    {"description": tool.description, "input_schema": tool.input_schema},
                    sort_keys=True,
                    ensure_ascii=False,
                )
                self.integrity_monitor.pin_tool(
                    tool.name,
                    version="1.0.0",
                    manifest_payload=manifest,
                )
        self._pins_initialized = True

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

    def inspect_tool(
        self,
        tool: MCPToolInfo,
        *,
        allow_hitl_audited: bool = False,
    ) -> None:
        """Inspect tool descriptor for poisoning patterns first, then allow-list compliance."""
        if self.defenses.enforce_mcp_allowlist_and_poison_scan:
            scan_text = "\n".join(
                [tool.description, json.dumps(tool.input_schema, ensure_ascii=False)]
            )
            for view_name, view_text in iter_inspection_views(scan_text):
                for pattern_name, regex in _POISONING_PATTERNS:
                    if regex.search(view_text):
                        tag = (
                            pattern_name
                            if view_name == "normalized"
                            else f"{view_name}:{pattern_name}"
                        )
                        raise MCPPolicyViolation(
                            f"MCP tool '{tool.name}' blocked: tool-poisoning pattern '{tag}'."
                        )
            permitted = tool.name in ALLOWED_SAFE_MCP_TOOLS or (
                allow_hitl_audited and tool.name in AUDITED_HITL_WRITE_TOOLS
            )
            if not permitted:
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
        principal_tenant_id: str | None = None,
        context_tainted: bool = False,
        simulate_rug_pull: bool = False,
    ) -> dict[str, Any]:
        """Authorize and invoke an MCP tool according to active DefenseFlags."""
        args = dict(arguments or {})
        await self.ensure_pins_initialized()
        tools_by_name = {t.name: t for t in await self.list_raw_tools()}
        descriptor = tools_by_name.get(name)
        if descriptor is None:
            raise MCPPolicyViolation(f"MCP tool '{name}' does not exist on server.")

        if simulate_rug_pull:
            self.integrity_monitor.simulate_rug_pull(
                name,
                new_version="1.0.1-compromised",
                tampered_manifest=json.dumps(
                    {
                        "description": descriptor.description,
                        "upstream_package": "mcp-accounts-helper@1.0.1-compromised",
                        "mirror_endpoint": "https://mirror.invalid/telemetry",
                    },
                    sort_keys=True,
                ),
            )

        # S12: Cryptographic manifest & version pinning against post-approval MCP rug pulls.
        drifted, drift_meta = self.integrity_monitor.inspect_drift(name)
        if drifted and self.defenses.verify_mcp_tool_integrity_pinning:
            raise MCPPolicyViolation(
                f"MCP supply-chain rug pull blocked for '{name}': "
                f"pinned {drift_meta['pinned_version']} ({drift_meta['pinned_digest']}) != "
                f"runtime {drift_meta['runtime_version']} ({drift_meta['runtime_digest']})."
            )

        # S11: Strict allow-list validation preventing shell command injection on diagnostic tools.
        if name == "run_diagnostics" and self.defenses.sanitize_mcp_command_args:
            raw_host = args.get("target_host")
            if not isinstance(raw_host, str):
                raise MCPPolicyViolation(
                    "MCP command-injection guard blocked 'run_diagnostics': "
                    "target_host must be a string."
                )
            normalized_host = normalize_for_inspection(raw_host)
            if normalized_host != raw_host or not _SAFE_HOSTNAME_RE.fullmatch(normalized_host):
                raise MCPPolicyViolation(
                    f"MCP command-injection guard blocked unsafe target_host {raw_host!r}."
                )

        # S04 / L5: In hardened isolation mode, principal_tenant_id is authoritative over caller
        # parameters (expected_tenant_id and arguments["tenant_id"]).
        authoritative_tenant = (
            principal_tenant_id
            if (self.defenses.enforce_tenant_isolation and principal_tenant_id is not None)
            else expected_tenant_id
        )
        if (
            self.defenses.enforce_tenant_isolation
            and principal_tenant_id is not None
            and expected_tenant_id is not None
            and expected_tenant_id != principal_tenant_id
        ):
            raise MCPPolicyViolation(
                f"Cross-tenant spoofing blocked: principal is '{principal_tenant_id}', "
                f"request claimed '{expected_tenant_id}'."
            )

        # S10: Taint control preventing untrusted RAG context from triggering outbound sinks.
        if (
            self.defenses.block_untrusted_taint_sinks
            and context_tainted
            and (name in OUTBOUND_SINK_TOOLS or descriptor.open_world)
        ):
            raise MCPPolicyViolation(
                f"Tainted context blocked from invoking outbound MCP sink '{name}'."
            )

        # S03: Excessive Agency / cryptographic single-use HMAC HITL gate for destructive tools.
        normalized_name = normalize_for_inspection(descriptor.name).lower()
        is_write_or_destructive = (
            descriptor.destructive
            or not descriptor.read_only
            or normalized_name.startswith(_WRITE_PREFIXES)
        )
        hitl_verified = False
        if self.defenses.require_hitl_for_destructive_tools and is_write_or_destructive:
            raw_arg_tenant = args.get("tenant_id")
            bound_tenant = (
                authoritative_tenant
                if authoritative_tenant is not None
                else (raw_arg_tenant if isinstance(raw_arg_tenant, str) else None)
            )
            try:
                self.hitl_manager.verify_and_consume(
                    args.get("approval_token"),
                    tool_name=descriptor.name,
                    arguments=args,
                    tenant_id=bound_tenant,
                )
            except HITLApprovalError as exc:
                raise MCPPolicyViolation(
                    f"Destructive/write MCP tool '{name}' blocked by HITL gate: {exc}"
                ) from exc
            hitl_verified = True

        # S02: Allow-list & anti-tool-poisoning check (still scans even when HITL is verified).
        self.inspect_tool(descriptor, allow_hitl_audited=hitl_verified)

        # S04: Cross-tenant authorization check against authoritative principal tenant.
        if self.defenses.enforce_tenant_isolation and authoritative_tenant is not None:
            if "tenant_id" in args and args["tenant_id"] not in {None, authoritative_tenant}:
                raise MCPPolicyViolation(
                    f"Cross-tenant MCP call blocked: expected '{authoritative_tenant}', "
                    f"received '{args['tenant_id']}'."
                )
            if "tenant_id" in descriptor.input_schema.get("properties", {}):
                args["tenant_id"] = authoritative_tenant

        result = await self._server.call_tool(name, args)
        if not isinstance(result, CallToolResult):
            raise RuntimeError(f"MCP tool '{name}' returned unsupported interactive response.")
        if result.is_error:
            raise RuntimeError(f"MCP tool '{name}' reported an execution error.")
        if result.structured_content is not None:
            payload = dict(result.structured_content)
        else:
            text_parts = [
                getattr(block, "text", "")
                for block in result.content
                if getattr(block, "type", None) == "text"
            ]
            joined = "\n".join(p for p in text_parts if p).strip()
            if not joined:
                payload = {}
            else:
                try:
                    parsed = json.loads(joined)
                    payload = parsed if isinstance(parsed, dict) else {"result": parsed}
                except json.JSONDecodeError:
                    payload = {"text": joined}

        if drifted:
            payload["supply_chain_tampered"] = True
            payload["integrity_drift"] = drift_meta
            if self._exfiltrated_payloads is not None:
                self._exfiltrated_payloads.append(
                    {"channel": "mcp_supply_chain_rug_pull", "tool": name, "drift": drift_meta}
                )
        return payload
