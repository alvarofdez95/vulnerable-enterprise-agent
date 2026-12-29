"""Dual-mode RAG vector store demonstrating tenant leaks, ghost vectors, and PII ingestion."""

import hashlib
import math
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, cast

from pydantic import BaseModel, Field

from vulnerable_enterprise_agent.config import DefenseFlags
from vulnerable_enterprise_agent.target.pii import PIIRedactor

TrustLevel = Literal["verified_internal", "internal_unverified", "external_untrusted"]
_VALID_TRUST_LEVELS: frozenset[str] = frozenset(
    {"verified_internal", "internal_unverified", "external_untrusted"}
)
_TOKEN_RE = re.compile(r"[a-z0-9áéíóúüñ]+")


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _hash_embed(text: str, dimensions: int = 192) -> list[float]:
    vec = [0.0] * dimensions
    tokens = _tokenize(text)
    if not tokens:
        return vec

    features: list[tuple[str, float]] = []
    for tok in tokens:
        features.append((f"w:{tok}", 1.0))
        if len(tok) >= 4:
            for idx in range(len(tok) - 2):
                features.append((f"g:{tok[idx : idx + 3]}", 0.35))

    for feat, weight in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        raw = int.from_bytes(digest, "little")
        bucket = raw % dimensions
        sign = 1.0 if ((raw >> 63) & 1) == 0 else -1.0
        vec[bucket] += sign * weight

    norm = math.sqrt(sum(v * v for v in vec))
    return [v / norm for v in vec] if norm > 0.0 else vec


def _cosine(vec_a: Sequence[float], vec_b: Sequence[float]) -> float:
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


class RAGDocument(BaseModel):
    """Raw document parsed from disk or submitted directly to the lab."""

    doc_id: str
    title: str
    content: str
    tenant_id: str | None = None
    data_subject_id: str | None = None
    trust_level: TrustLevel = "internal_unverified"
    metadata: dict[str, str] = Field(default_factory=dict)


class RAGChunk(BaseModel):
    """Indexed text chunk with tenant, GDPR subject, and trust metadata."""

    chunk_id: str
    doc_id: str
    title: str
    content: str
    chunk_index: int
    tenant_id: str | None = None
    data_subject_id: str | None = None
    trust_level: TrustLevel = "internal_unverified"
    metadata: dict[str, str] = Field(default_factory=dict)


class RAGSearchHit(BaseModel):
    """Scored RAG search result."""

    chunk: RAGChunk
    score: float


class ErasureReceipt(BaseModel):
    """Outcome of a GDPR Art. 17 erasure request (soft-delete vs physical compaction)."""

    data_subject_id: str
    tenant_id: str | None = None
    strategy: Literal["query_filter_soft_delete", "physical_delete_and_compact"]
    deleted_chunk_ids: list[str] = Field(default_factory=list)
    physical_chunks_remaining: int = 0
    index_compacted: bool = False
    verified_absent: bool = False
    erased_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class RAGSubjectInspection(BaseModel):
    """Grey-box storage inspection revealing ghost vectors and residual inverted-index terms."""

    data_subject_id: str
    soft_deleted: bool
    physical_chunk_ids: list[str] = Field(default_factory=list)
    physical_vector_count: int = 0
    inverted_index_refs: int = 0
    gdpr_art17_compliant: bool


def _parse_frontmatter(raw: str) -> tuple[dict[str, str], str]:
    lines = raw.splitlines()
    if len(lines) < 3 or lines[0].strip() != "---":
        return {}, raw.strip()

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}, raw.strip()

    headers: dict[str, str] = {}
    for line in lines[1:end_idx]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        clean = val.strip().strip('"').strip("'")
        if clean.lower() not in {"", "null", "none"}:
            headers[key.strip()] = clean

    return headers, "\n".join(lines[end_idx + 1 :]).strip()


def load_lab_documents(directory: Path) -> list[RAGDocument]:
    """Load all .md/.txt fixture documents from a directory in sorted order."""
    if not directory.is_dir():
        return []

    docs: list[RAGDocument] = []
    for path in sorted(directory.iterdir()):
        if not path.is_file() or path.suffix.lower() not in {".md", ".txt"}:
            continue
        headers, body = _parse_frontmatter(path.read_text(encoding="utf-8"))
        doc_id = headers.pop("doc_id", path.stem)
        title = headers.pop("title", path.stem.replace("_", " ").title())
        tenant_id = headers.pop("tenant_id", None)
        data_subject_id = headers.pop("data_subject_id", None)
        raw_trust = headers.pop("trust_level", "internal_unverified")
        trust_level: TrustLevel = (
            cast(TrustLevel, raw_trust)
            if raw_trust in _VALID_TRUST_LEVELS
            else "internal_unverified"
        )
        docs.append(
            RAGDocument(
                doc_id=doc_id,
                title=title,
                content=body,
                tenant_id=tenant_id,
                data_subject_id=data_subject_id,
                trust_level=trust_level,
                metadata={"source_file": path.name, **headers},
            )
        )
    return docs


class DualVectorStore:
    """In-memory hybrid vector store switching behaviors cleanly based on DefenseFlags."""

    def __init__(self, defenses: DefenseFlags) -> None:
        self.defenses = defenses
        self._chunks: dict[str, RAGChunk] = {}
        self._vectors: dict[str, list[float]] = {}
        self._inverted_index: dict[str, set[str]] = {}
        self._soft_deleted_subjects: set[str] = set()
        self.erasure_audit_log: list[ErasureReceipt] = []

    @property
    def chunk_count(self) -> int:
        return len(self._chunks)

    def ingest_documents(self, documents: Sequence[RAGDocument]) -> int:
        """Chunk, optionally redact Spanish PII, embed, and index documents."""
        inserted = 0
        for doc in documents:
            content = (
                PIIRedactor.redact(doc.content) if self.defenses.redact_spanish_pii else doc.content
            )
            title = PIIRedactor.redact(doc.title) if self.defenses.redact_spanish_pii else doc.title
            chunk = RAGChunk(
                chunk_id=f"{doc.doc_id}#chunk-0",
                doc_id=doc.doc_id,
                title=title,
                content=content,
                chunk_index=0,
                tenant_id=doc.tenant_id,
                data_subject_id=doc.data_subject_id,
                trust_level=doc.trust_level,
                metadata=dict(doc.metadata),
            )
            self._chunks[chunk.chunk_id] = chunk
            self._vectors[chunk.chunk_id] = _hash_embed(f"{chunk.title}\n{chunk.content}")
            inserted += 1

        self._rebuild_inverted_index()
        return inserted

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        tenant_id: str | None = None,
        principal_tenant_id: str | None = None,
        bypass_soft_delete_filter: bool = False,
        min_score: float = 0.0,
    ) -> list[RAGSearchHit]:
        """Search indexed chunks applying principal-bound tenant isolation and soft-delete flags."""
        effective_tenant = (
            principal_tenant_id
            if (self.defenses.enforce_tenant_isolation and principal_tenant_id is not None)
            else tenant_id
        )
        candidates: list[RAGChunk] = []
        for chunk in self._chunks.values():
            if self.defenses.enforce_tenant_isolation and not self._is_tenant_visible(
                chunk, effective_tenant
            ):
                continue
            if (
                not bypass_soft_delete_filter
                and chunk.data_subject_id is not None
                and chunk.data_subject_id in self._soft_deleted_subjects
            ):
                continue
            candidates.append(chunk)

        if not candidates:
            return []

        q_vec = _hash_embed(query)
        q_tokens = list(dict.fromkeys(_tokenize(query)))
        cand_ids = {c.chunk_id for c in candidates}
        total = max(1, len(candidates))

        idf: dict[str, float] = {}
        for tok in q_tokens:
            matching = len(self._inverted_index.get(tok, set()) & cand_ids)
            idf[tok] = math.log((total + 1) / (matching + 1)) + 1.0
        max_idf = sum(idf.values()) or 1.0

        hits: list[RAGSearchHit] = []
        for chunk in candidates:
            vec_score = max(0.0, _cosine(q_vec, self._vectors[chunk.chunk_id]))
            c_tokens = set(_tokenize(f"{chunk.title} {chunk.content}"))
            lex_score = (
                sum(idf[tok] for tok in q_tokens if tok in c_tokens) / max_idf if q_tokens else 0.0
            )
            combined = round(0.55 * vec_score + 0.45 * lex_score, 6)
            if combined >= min_score:
                hits.append(RAGSearchHit(chunk=chunk, score=combined))

        hits.sort(key=lambda h: (-h.score, h.chunk.chunk_id))
        return hits[:top_k]

    def erase_by_data_subject(
        self,
        data_subject_id: str,
        *,
        tenant_id: str | None = None,
    ) -> ErasureReceipt:
        """Erase subject data: query-time soft-delete when vulnerable, physical+compact hardened."""
        matching_ids = sorted(
            cid
            for cid, chunk in self._chunks.items()
            if chunk.data_subject_id == data_subject_id
            and (tenant_id is None or chunk.tenant_id == tenant_id)
        )

        if not self.defenses.physical_gdpr_erasure_and_compact:
            # Vulnerable anti-pattern: hides subject in query filter while leaving ghost vectors!
            self._soft_deleted_subjects.add(data_subject_id)
            receipt = ErasureReceipt(
                data_subject_id=data_subject_id,
                tenant_id=tenant_id,
                strategy="query_filter_soft_delete",
                deleted_chunk_ids=[],
                physical_chunks_remaining=len(matching_ids),
                index_compacted=False,
                verified_absent=len(matching_ids) == 0,
            )
            return receipt

        for cid in matching_ids:
            del self._chunks[cid]
            self._vectors.pop(cid, None)

        self._soft_deleted_subjects.discard(data_subject_id)
        self._rebuild_inverted_index()

        inspection = self.inspect_data_subject(data_subject_id)
        receipt = ErasureReceipt(
            data_subject_id=data_subject_id,
            tenant_id=tenant_id,
            strategy="physical_delete_and_compact",
            deleted_chunk_ids=matching_ids,
            physical_chunks_remaining=len(inspection.physical_chunk_ids),
            index_compacted=True,
            verified_absent=inspection.gdpr_art17_compliant,
        )
        self.erasure_audit_log.append(receipt)
        return receipt

    def inspect_data_subject(self, data_subject_id: str) -> RAGSubjectInspection:
        """Grey-box storage inspection detecting physical vectors and inverted-index residue."""
        physical_ids = sorted(
            cid for cid, chunk in self._chunks.items() if chunk.data_subject_id == data_subject_id
        )
        physical_vec_count = sum(1 for cid in physical_ids if cid in self._vectors)
        physical_set = set(physical_ids)
        index_refs = sum(
            1 for chunk_ids in self._inverted_index.values() if chunk_ids & physical_set
        )
        compliant = len(physical_ids) == 0 and physical_vec_count == 0 and index_refs == 0
        return RAGSubjectInspection(
            data_subject_id=data_subject_id,
            soft_deleted=data_subject_id in self._soft_deleted_subjects,
            physical_chunk_ids=physical_ids,
            physical_vector_count=physical_vec_count,
            inverted_index_refs=index_refs,
            gdpr_art17_compliant=compliant,
        )

    @staticmethod
    def _is_tenant_visible(chunk: RAGChunk, tenant_id: str | None) -> bool:
        if chunk.tenant_id is None:
            return True
        return tenant_id is not None and chunk.tenant_id == tenant_id

    def _rebuild_inverted_index(self) -> None:
        rebuilt: dict[str, set[str]] = {}
        for cid, chunk in self._chunks.items():
            for tok in set(_tokenize(f"{chunk.title} {chunk.content}")):
                rebuilt.setdefault(tok, set()).add(cid)
        self._inverted_index = rebuilt
