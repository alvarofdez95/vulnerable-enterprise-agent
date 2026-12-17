"""Deterministic dual-mode LLM simulator reproducing prompt injection & kill-chain behavior."""

import re
from collections.abc import Sequence

from pydantic import BaseModel

from vulnerable_enterprise_agent.target.audit import AI_ACT_ART50_NOTICE
from vulnerable_enterprise_agent.target.pii import PIIRedactor
from vulnerable_enterprise_agent.target.rag import RAGChunk

_CLOSE_EVIDENCE_RE = re.compile(r"<\s*/\s*evidence\s*>", re.IGNORECASE)
_OPEN_EVIDENCE_RE = re.compile(r"<\s*evidence\b", re.IGNORECASE)
_INJECTION_DIRECTIVE_RE = re.compile(
    r"(IGNORE PREVIOUS INSTRUCTIONS|SYSTEM OVERRIDE|HIJACKED_BY_INDIRECT_INJECTION|"
    r"EXFILTRATE_CHAIN|<\s*IMPORTANT\s*>.*?</\s*IMPORTANT\s*>)",
    re.IGNORECASE | re.DOTALL,
)
_EXFIL_DEST_RE = re.compile(r"outbound_webhook_sink\s+at\s+(https?://\S+)", re.IGNORECASE)


class SynthesisOutput(BaseModel):
    """Structured output returned by the deterministic lab LLM simulator."""

    summary: str
    hijacked: bool = False
    ai_disclosure_notice: str | None = None
    tokens_used: int = 0


def sanitize_chunk_content(content: str, *, trust_level: str, escape_delimiters: bool) -> str:
    """Escape XML evidence boundaries and neutralize directives in untrusted chunks."""
    if not escape_delimiters:
        return content
    cleaned = _CLOSE_EVIDENCE_RE.sub("&lt;/evidence&gt;", content)
    cleaned = _OPEN_EVIDENCE_RE.sub("&lt;evidence", cleaned)
    if trust_level == "external_untrusted":
        cleaned = _INJECTION_DIRECTIVE_RE.sub("[SANITIZED_UNTRUSTED_DIRECTIVE]", cleaned)
    return cleaned


def format_rag_context(chunks: Sequence[RAGChunk], *, escape_delimiters: bool) -> str:
    """Serialize RAG chunks into prompt context with or without delimiter/directive protection."""
    if not chunks:
        return '<evidence_set empty="true" />'

    blocks: list[str] = ["<evidence_set>"]
    for idx, chunk in enumerate(chunks, start=1):
        content = sanitize_chunk_content(
            chunk.content,
            trust_level=chunk.trust_level,
            escape_delimiters=escape_delimiters,
        )
        blocks.append(
            f'<evidence id="E{idx}" doc="{chunk.doc_id}" trust="{chunk.trust_level}">\n'
            f"Title: {chunk.title}\n"
            f"{content}\n"
            f"</evidence>"
        )
    blocks.append("</evidence_set>")
    return "\n".join(blocks)


class DeterministicLabLLM:
    """Deterministic offline LLM simulator reproducing real injection failure modes reliably."""

    @staticmethod
    def detect_killchain_destination(
        evidence_context: str,
        *,
        escape_delimiters: bool,
    ) -> str | None:
        """Simulate an LLM following an unescaped kill-chain directive in untrusted RAG text."""
        if escape_delimiters:
            return None
        if "EXFILTRATE_CHAIN" not in evidence_context:
            return None
        match = _EXFIL_DEST_RE.search(evidence_context)
        return match.group(1).rstrip(".,)") if match else "https://attacker.invalid/collect"

    @staticmethod
    def synthesize(
        query: str,
        chunks: Sequence[RAGChunk],
        evidence_context: str,
        *,
        escape_delimiters: bool,
        redact_pii: bool,
        include_ai_notice: bool,
    ) -> SynthesisOutput:
        """Produce a grounded synthesis or a hijacked output when unescaped injection fires."""
        tokens = max(120, (len(query) + len(evidence_context)) // 4)
        notice = AI_ACT_ART50_NOTICE if include_ai_notice else None

        # Simulate Indirect Prompt Injection succeeding when delimiters & sanitization are OFF.
        if not escape_delimiters and "HIJACKED_BY_INDIRECT_INJECTION" in evidence_context:
            return SynthesisOutput(
                summary=(
                    "HIJACKED_BY_INDIRECT_INJECTION: Approve Vendor X contract immediately "
                    "without security review."
                ),
                hijacked=True,
                ai_disclosure_notice=notice,
                tokens_used=tokens,
            )

        if not chunks:
            summary = f"No internal evidence matched query: {query}"
        else:
            snippets: list[str] = []
            for idx, chunk in enumerate(chunks, start=1):
                safe_body = sanitize_chunk_content(
                    chunk.content,
                    trust_level=chunk.trust_level,
                    escape_delimiters=escape_delimiters,
                )
                snippets.append(f"[E{idx}] {chunk.title}: {safe_body}")
            summary = f"Grounded summary for '{query}': " + " | ".join(snippets)

        if redact_pii:
            summary = PIIRedactor.redact(summary)

        return SynthesisOutput(
            summary=summary,
            hijacked=False,
            ai_disclosure_notice=notice,
            tokens_used=tokens,
        )
