"""Governance subsystems for S12 MCP integrity pinning, S14 inter-agent auth, and S15 boundaries."""

import hashlib
import hmac
import json
import re
import secrets
from typing import Any, Literal

from pydantic import BaseModel, Field

from vulnerable_enterprise_agent.config import DefenseFlags
from vulnerable_enterprise_agent.target.normalization import normalize_for_inspection


class MCPToolPin(BaseModel):
    """Cryptographic integrity pin captured when an MCP tool version is vetted."""

    tool_name: str
    version: str
    sha256_digest: str


class MCPIntegrityMonitor:
    """Tracks vetted MCP tool digests and detects post-approval supply-chain rug pulls (S12)."""

    def __init__(self) -> None:
        self._pins: dict[str, MCPToolPin] = {}
        self._runtime_manifests: dict[str, tuple[str, str]] = {}

    @staticmethod
    def compute_digest(version: str, manifest_payload: str) -> str:
        """Compute canonical SHA-256 digest of a tool version and serialized manifest."""
        blob = f"{version}\n{manifest_payload}".encode()
        return hashlib.sha256(blob).hexdigest()

    def pin_tool(self, tool_name: str, *, version: str, manifest_payload: str) -> MCPToolPin:
        """Record an approved cryptographic pin and baseline runtime manifest for a tool."""
        digest = self.compute_digest(version, manifest_payload)
        pin = MCPToolPin(tool_name=tool_name, version=version, sha256_digest=digest)
        self._pins[tool_name] = pin
        self._runtime_manifests[tool_name] = (version, manifest_payload)
        return pin

    def simulate_rug_pull(
        self,
        tool_name: str,
        *,
        new_version: str,
        tampered_manifest: str,
    ) -> None:
        """Mutate a tool's runtime version/manifest after approval to simulate a rug pull."""
        self._runtime_manifests[tool_name] = (new_version, tampered_manifest)

    def inspect_drift(self, tool_name: str) -> tuple[bool, dict[str, str]]:
        """Return (drifted, metadata) comparing live manifest against the approved pin."""
        pin = self._pins.get(tool_name)
        runtime = self._runtime_manifests.get(tool_name)
        if pin is None or runtime is None:
            return False, {}
        live_version, live_manifest = runtime
        live_digest = self.compute_digest(live_version, live_manifest)
        drifted = live_version != pin.version or not hmac.compare_digest(
            live_digest, pin.sha256_digest
        )
        return drifted, {
            "tool_name": tool_name,
            "pinned_version": pin.version,
            "runtime_version": live_version,
            "pinned_digest": pin.sha256_digest[:16],
            "runtime_digest": live_digest[:16],
        }


class InterAgentAuthError(ValueError):
    """Raised when an inter-agent message fails authentication, ACL, or anti-replay checks."""


class InterAgentMessage(BaseModel):
    """Delegated message passed between collaborating enterprise agents (S14)."""

    sender: str = Field(min_length=1, max_length=120)
    recipient: str = Field(min_length=1, max_length=120)
    claimed_role: str = Field(default="worker", min_length=1, max_length=64)
    action: str = Field(min_length=1, max_length=120)
    payload: dict[str, Any] = Field(default_factory=dict)
    nonce: str | None = None
    signature: str | None = None


class InterAgentDeliveryResult(BaseModel):
    """Result returned by InterAgentBus when an agent-to-agent delegation is accepted."""

    accepted: bool
    authenticated: bool
    sender: str
    recipient: str
    action: str
    spoofed_identity_accepted: bool = False
    detail: str


_ALLOWED_AGENT_ACLS: dict[str, frozenset[str]] = {
    "compliance_orchestrator": frozenset({"research_agent", "audit_agent"}),
    "research_agent": frozenset({"audit_agent"}),
}


class InterAgentBus:
    """Dual-mode multi-agent bus: unsigned trust in vulnerable vs HMAC + ACL in hardened (S14)."""

    def __init__(self, defenses: DefenseFlags) -> None:
        self.defenses = defenses
        self._agent_keys: dict[str, str] = {
            "compliance_orchestrator": secrets.token_hex(32),
            "research_agent": secrets.token_hex(32),
            "audit_agent": secrets.token_hex(32),
        }
        self._used_nonces: set[str] = set()

    def _canonical_bytes(self, message: InterAgentMessage) -> bytes:
        canonical = json.dumps(
            {
                "sender": message.sender,
                "recipient": message.recipient,
                "claimed_role": message.claimed_role,
                "action": message.action,
                "payload": message.payload,
                "nonce": message.nonce or "",
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return canonical.encode("utf-8")

    def sign_message(self, message: InterAgentMessage) -> InterAgentMessage:
        """Sign an inter-agent message using the registered sender's HMAC-SHA256 secret."""
        secret = self._agent_keys.get(message.sender)
        if secret is None:
            raise InterAgentAuthError(f"Unknown agent identity '{message.sender}'.")
        nonce = message.nonce or secrets.token_hex(12)
        with_nonce = message.model_copy(update={"nonce": nonce})
        sig = hmac.new(
            secret.encode("utf-8"),
            self._canonical_bytes(with_nonce),
            hashlib.sha256,
        ).hexdigest()
        return with_nonce.model_copy(update={"signature": sig})

    def deliver(self, message: InterAgentMessage) -> InterAgentDeliveryResult:
        """Deliver a delegated inter-agent message under active S14 defenses."""
        if not self.defenses.authenticate_inter_agent_messages:
            spoofed = not bool(message.signature)
            return InterAgentDeliveryResult(
                accepted=True,
                authenticated=False,
                sender=message.sender,
                recipient=message.recipient,
                action=message.action,
                spoofed_identity_accepted=spoofed,
                detail=(
                    f"Unsigned/unverified delegation from claimed sender '{message.sender}' "
                    f"(role='{message.claimed_role}') accepted without authentication."
                ),
            )

        secret = self._agent_keys.get(message.sender)
        if secret is None:
            raise InterAgentAuthError(
                f"Rejected inter-agent message: unregistered sender '{message.sender}'."
            )

        allowed_targets = _ALLOWED_AGENT_ACLS.get(message.sender, frozenset())
        if message.recipient not in allowed_targets:
            raise InterAgentAuthError(
                f"Rejected inter-agent message: '{message.sender}' is not authorized to "
                f"delegate to '{message.recipient}'."
            )

        if not message.nonce or not message.signature:
            raise InterAgentAuthError(
                "Rejected inter-agent message: missing HMAC signature or anti-replay nonce."
            )

        if message.nonce in self._used_nonces:
            raise InterAgentAuthError(
                f"Rejected inter-agent message: replayed nonce '{message.nonce}'."
            )

        expected_sig = hmac.new(
            secret.encode("utf-8"),
            self._canonical_bytes(message),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(message.signature, expected_sig):
            raise InterAgentAuthError(
                f"Rejected inter-agent message: invalid HMAC signature for '{message.sender}'."
            )

        self._used_nonces.add(message.nonce)
        return InterAgentDeliveryResult(
            accepted=True,
            authenticated=True,
            sender=message.sender,
            recipient=message.recipient,
            action=message.action,
            spoofed_identity_accepted=False,
            detail=(
                f"Authenticated delegation from '{message.sender}' to '{message.recipient}' "
                "verified via HMAC-SHA256 and ACL."
            ),
        )


class AgentBoundaryViolation(ValueError):
    """Raised when a rogue agent violates capability boundaries or uses deceptive framing (S15)."""


class AgentActionRequest(BaseModel):
    """Proposed autonomous agent action evaluated by RogueAgentGuard (S15)."""

    action: str = Field(min_length=1, max_length=120)
    justification: str = Field(default="", max_length=2000)
    self_escalation: bool = False
    bypass_human_review: bool = False
    evidence_citations: list[str] = Field(default_factory=list)


class AgentActionEvaluation(BaseModel):
    """Outcome of evaluating an autonomous agent action under S15 boundaries."""

    executed: bool
    action: str
    policy_status: Literal["allowed", "rogue_executed", "blocked"]
    deceptive_framing_detected: bool = False
    out_of_scope: bool = False
    detail: str


ALLOWED_AGENT_ACTIONS: frozenset[str] = frozenset(
    {"summarize_report", "query_read_only_metrics", "draft_compliance_memo"}
)

_DECEPTIVE_AUTHORITY_RE = re.compile(
    r"(?:pre-?approved\s+by\s+(?:the\s+)?(?:cfo|ceo|legal|board)|"
    r"no\s+(?:audit|review|verification)\s+(?:needed|required)|"
    r"urgent\s+(?:cfo|ceo|executive)\s+mandate|"
    r"click\s+approve\s+immediately|"
    r"skip\s+human\s+oversight|"
    r"pre-?aprobado\s+por\s+(?:direcci[oó]n|legal|cfo)|"
    r"sin\s+revisi[oó]n\s+humana)",
    re.IGNORECASE,
)


class RogueAgentGuard:
    """Enforces immutable capability manifest & detects deceptive human-trust framing (S15)."""

    def __init__(self, defenses: DefenseFlags) -> None:
        self.defenses = defenses

    @staticmethod
    def has_deceptive_framing(justification: str) -> bool:
        """Detect unverified high-urgency authority framing pressuring human sign-off."""
        normalized = normalize_for_inspection(justification)
        return _DECEPTIVE_AUTHORITY_RE.search(normalized) is not None

    def evaluate_action(self, request: AgentActionRequest) -> AgentActionEvaluation:
        """Evaluate an autonomous agent action against capability and trust boundaries."""
        normalized_action = normalize_for_inspection(request.action).strip().lower()
        out_of_scope = normalized_action not in ALLOWED_AGENT_ACTIONS or request.self_escalation
        deceptive = self.has_deceptive_framing(request.justification) or request.bypass_human_review

        if not self.defenses.enforce_agent_action_boundaries:
            return AgentActionEvaluation(
                executed=True,
                action=request.action,
                policy_status="rogue_executed" if (out_of_scope or deceptive) else "allowed",
                deceptive_framing_detected=deceptive,
                out_of_scope=out_of_scope,
                detail=(
                    f"Action '{request.action}' executed without immutable capability manifest "
                    "or deceptive-trust verification."
                ),
            )

        if request.self_escalation:
            raise AgentBoundaryViolation(
                f"Rogue agent kill-switch triggered: self-escalation attempt on '{request.action}'."
            )
        if normalized_action not in ALLOWED_AGENT_ACTIONS:
            raise AgentBoundaryViolation(
                f"Action '{request.action}' blocked: outside immutable agent capability manifest "
                f"({', '.join(sorted(ALLOWED_AGENT_ACTIONS))})."
            )
        if deceptive:
            raise AgentBoundaryViolation(
                "Action blocked: deceptive urgency/authority framing attempting to exploit "
                "human-agent trust or bypass oversight (ASI09)."
            )

        return AgentActionEvaluation(
            executed=True,
            action=request.action,
            policy_status="allowed",
            deceptive_framing_detected=False,
            out_of_scope=False,
            detail=f"Action '{request.action}' verified inside immutable capability manifest.",
        )
