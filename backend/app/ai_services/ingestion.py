"""Ingestion and reindexing for the ScamShield knowledge base.

Only two source classes are allowed:
- explicitly curated documents loaded from the approved manifest, and
- community reports whose current database status is ``"approved"``.

Arbitrary user scans and pending/rejected reports are never indexed.
"""

from __future__ import annotations

import hashlib
import logging
import math
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.models.db_models import KnowledgeChunk, Report

from .chunking import DEFAULT_CHUNK_SIZE, DEFAULT_OVERLAP, chunk_text
from .curated_sources import load_curated_documents
from .documents import (
    ALLOWED_SOURCE_TYPES,
    APPROVED_REPORT,
    CURATED_DOCUMENT,
    KnowledgeDocument,
)
from .embeddings import build_embedding_service
from .sanitize import safe_source_url, sanitize_ai_text
from .store import (
    delete_document_chunks,
    purge_stale_curated_chunks,
    purge_stale_report_chunks,
)

logger = logging.getLogger("scamshield.ai")


class SourceNotAllowedError(ValueError):
    """Raised when a document is not eligible for the knowledge base."""


class EmbeddingOutputError(ValueError):
    """Raised when an embedder returns invalid vectors or metadata."""


@dataclass(frozen=True)
class ReindexResult:
    """Counts returned by a knowledge-base reindex run."""

    documents_indexed: int = 0
    curated_documents: int = 0
    approved_reports: int = 0
    chunks_written: int = 0
    stale_chunks_removed: int = 0
    duplicates_skipped: int = 0


def report_document_id(report_id: str) -> str:
    """Return a stable document ID for an approved community report."""
    return str(
        uuid.uuid5(uuid.NAMESPACE_URL, f"scamshield:approved-report:{report_id}")
    )


def document_from_report(report: Report) -> KnowledgeDocument:
    """Build one ingestible document from an approved report.

    Only public-safe fields enter metadata: no reporter key, user id or
    reviewer identity. Content sanitization happens during ingestion.
    """
    metadata = {
        "approval_status": "approved",
        "campaign_id": report.campaign_id,
        "report_id": report.id,
        "created_at": report.created_at.isoformat() if report.created_at else None,
        "published_at": (
            report.created_at.date().isoformat() if report.created_at else None
        ),
        "reported_value_type": report.reported_value_type,
        "reviewed_at": (
            report.reviewed_at.isoformat() if report.reviewed_at else None
        ),
        "scam_type": report.scam_type,
        "scam_categories": [report.scam_type] if report.scam_type else [],
        "language": "en",
        "document_type": "community_report",
        "source": "community_report",
        "publisher": None,
        "source_url": None,
        "reference_title": f"Approved {report.scam_type} report",
        "license": None,
    }
    return KnowledgeDocument(
        document_id=report_document_id(report.id),
        source_type=APPROVED_REPORT,
        source_id=report.id,
        title=f"Approved {report.scam_type} report",
        content=report.content or "",
        metadata=metadata,
    )


def documents_from_approved_reports(db: Session) -> list[KnowledgeDocument]:
    """Build documents only for reports currently marked ``approved``."""
    rows = (
        db.query(Report)
        .filter(Report.status == "approved")
        .order_by(Report.created_at, Report.id)
        .all()
    )
    return [document_from_report(report) for report in rows]


def _require_text(value: Any, field: str, *, max_len: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SourceNotAllowedError(f"{field} must be a non-empty string")
    text = value.strip()
    if len(text) > max_len:
        raise SourceNotAllowedError(f"{field} is longer than {max_len} characters")
    return text


def _coerce_output_vectors(raw: Any, expected_count: int) -> list[list[float]]:
    if hasattr(raw, "tolist"):
        raw = raw.tolist()
    if raw is None or isinstance(raw, (str, bytes)):
        raise EmbeddingOutputError("embedder returned an invalid result")
    try:
        rows = list(raw)
    except TypeError as exc:
        raise EmbeddingOutputError("embedder returned an invalid result") from exc
    if expected_count == 1 and rows and isinstance(rows[0], (int, float)):
        rows = [rows]
    if len(rows) != expected_count:
        raise EmbeddingOutputError(
            "embedder returned the wrong number of vectors "
            f"(expected {expected_count}, got {len(rows)})"
        )

    vectors: list[list[float]] = []
    dimension: int | None = None
    for row in rows:
        if isinstance(row, (str, bytes)):
            raise EmbeddingOutputError("embedder returned a non-numeric vector")
        try:
            vector = [float(value) for value in row]
        except (TypeError, ValueError) as exc:
            raise EmbeddingOutputError(
                "embedder returned a non-numeric vector"
            ) from exc
        if not vector:
            raise EmbeddingOutputError("embedder returned an empty vector")
        if not all(math.isfinite(value) for value in vector):
            raise EmbeddingOutputError("embedder returned a non-finite value")
        if dimension is None:
            dimension = len(vector)
        elif len(vector) != dimension:
            raise EmbeddingOutputError("embedder returned vectors of mixed sizes")
        vectors.append(vector)
    return vectors


_PLAIN_METADATA_KEYS = frozenset(
    {
        "published_at",
        "created_at",
        "reviewed_at",
        "report_id",
        "campaign_id",
        "manifest_version",
        "source_version",
        "version",
        "content_sha256",
        "source_content_sha256",
        "relative_path",
        "curation",
        "document_type",
        "language",
        "approval_status",
        "scam_categories",
        "tags",
        "source",
        "reported_value_type",
        "scam_type",
    }
)


def _sanitize_metadata_value(value: Any, *, depth: int = 0) -> Any:
    """Redact secrets/PII from stored metadata while keeping bounded structure."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return sanitize_ai_text(value, max_chars=2000)
    if depth < 2 and isinstance(value, list):
        return [
            _sanitize_metadata_value(item, depth=depth + 1)
            for item in value[:50]
        ]
    if depth < 2 and isinstance(value, dict):
        cleaned_dict: dict[str, Any] = {}
        for key, item in list(value.items())[:50]:
            if not isinstance(key, str):
                continue
            safe_key = sanitize_ai_text(key, max_chars=64)
            if safe_key:
                cleaned_dict[safe_key] = _sanitize_metadata_value(
                    item, depth=depth + 1
                )
        return cleaned_dict
    return None


def _plain_metadata(value: Any) -> Any:
    """Keep structural metadata (dates, ids, enums) without OTP-style mangling."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        cleaned = "".join(ch for ch in value if ch.isprintable()).strip()
        return cleaned[:500]
    if isinstance(value, list):
        out: list[Any] = []
        for item in value[:50]:
            if isinstance(item, str):
                cleaned = "".join(ch for ch in item if ch.isprintable()).strip()
                if cleaned:
                    out.append(cleaned[:200])
            elif isinstance(item, (bool, int, float)) or item is None:
                out.append(item)
        return out
    return None


def _sanitize_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, value in metadata.items():
        if not isinstance(key, str):
            continue
        safe_key = sanitize_ai_text(key, max_chars=64)
        if not safe_key:
            continue
        if safe_key == "source_url" and isinstance(value, str):
            safe_url = safe_source_url(value)
            if safe_url:
                cleaned[safe_key] = safe_url
            continue
        if safe_key in _PLAIN_METADATA_KEYS:
            cleaned[safe_key] = _plain_metadata(value)
            continue
        cleaned[safe_key] = _sanitize_metadata_value(value)
    return cleaned


class KnowledgeIngestionService:
    """Chunk, embed, and persist eligible knowledge documents."""

    def __init__(
        self,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        overlap_chars: int = DEFAULT_OVERLAP,
    ) -> None:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be greater than 0")
        if overlap_chars < 0 or overlap_chars >= chunk_size:
            raise ValueError("overlap_chars must be between 0 and chunk_size - 1")
        self.chunk_size = chunk_size
        self.overlap_chars = overlap_chars

    def _validate_document(self, db: Session, document: KnowledgeDocument) -> None:
        if not isinstance(document, KnowledgeDocument):
            raise SourceNotAllowedError("document must be a KnowledgeDocument")
        _require_text(document.document_id, "document_id", max_len=64)
        _require_text(document.source_id, "source_id", max_len=128)
        _require_text(document.title, "title", max_len=300)
        if not isinstance(document.content, str):
            raise SourceNotAllowedError("content must be a string")
        if not isinstance(document.metadata, dict):
            raise SourceNotAllowedError("metadata must be a mapping")

        if document.source_type not in ALLOWED_SOURCE_TYPES:
            raise SourceNotAllowedError(
                "source_type must be an approved_report or curated_document"
            )

        if document.source_type == APPROVED_REPORT:
            report = db.get(Report, document.source_id)
            if report is None or report.status != "approved":
                raise SourceNotAllowedError(
                    "only admin-approved community reports can be indexed"
                )
        else:
            # Curated documents must come from the strict manifest loader.
            if document.metadata.get("curation") != "explicit_manifest":
                raise SourceNotAllowedError(
                    "only explicitly curated manifest documents can be indexed"
                )
            if document.source_id != document.document_id:
                raise SourceNotAllowedError(
                    "curated document source_id must match document_id"
                )

    def _embed_chunks(
        self, embedder: Any, texts: list[str]
    ) -> tuple[list[list[float]], str, str]:
        model_name = getattr(embedder, "model_name", None)
        model_version = getattr(embedder, "model_version", None)
        if not isinstance(model_name, str) or not model_name.strip():
            raise EmbeddingOutputError("embedder must provide model_name")
        if not isinstance(model_version, str) or not model_version.strip():
            raise EmbeddingOutputError("embedder must provide model_version")
        embed = getattr(embedder, "embed_texts", None)
        if not callable(embed):
            raise EmbeddingOutputError("embedder must provide embed_texts()")
        vectors = _coerce_output_vectors(embed(texts), len(texts))
        return vectors, model_name.strip(), model_version.strip()

    def _find_duplicate(
        self, db: Session, document_id: str, content_digest: str
    ) -> bool:
        """True when another document already stores identical content.

        Compares the content hash kept in each document's first chunk
        metadata. Only one row per indexed document is loaded.
        """
        rows = (
            db.query(KnowledgeChunk)
            .filter(
                KnowledgeChunk.chunk_index == 0,
                KnowledgeChunk.document_id != document_id,
            )
            .all()
        )
        for row in rows:
            metadata = row.source_metadata
            if isinstance(metadata, dict) and (
                metadata.get("content_sha256") == content_digest
            ):
                return True
        return False

    def ingest_document(
        self,
        db: Session,
        document: KnowledgeDocument,
        embedder: Any,
        *,
        commit: bool = True,
        seen_hashes: set[str] | None = None,
    ) -> int:
        """Replace stored chunks for one document with freshly embedded ones.

        Identical content already indexed under another document is skipped
        (deduplication); any stale chunks for this document are removed.
        """
        self._validate_document(db, document)
        # Use the same sanitizer as prompts/outputs so URL parameters, email
        # addresses, credentials and PII never enter chunk storage or vectors.
        sanitized_content = sanitize_ai_text(document.content)
        sanitized_title = sanitize_ai_text(document.title)
        content_digest = hashlib.sha256(
            sanitized_content.encode("utf-8")
        ).hexdigest()
        is_duplicate = content_digest in (seen_hashes or set()) or (
            self._find_duplicate(db, document.document_id, content_digest)
        )
        if is_duplicate:
            delete_document_chunks(db, document.document_id)
            if commit:
                db.commit()
            else:
                db.flush()
            logger.info(
                "Knowledge deduplication: skipped identical document (type=%s)",
                document.source_type,
            )
            return 0

        chunks = chunk_text(
            sanitized_content,
            max_chars=self.chunk_size,
            overlap_chars=self.overlap_chars,
        )

        rows: list[KnowledgeChunk] = []
        if chunks:
            vectors, model_name, model_version = self._embed_chunks(
                embedder, [chunk.text for chunk in chunks]
            )
            source_metadata = _sanitize_metadata(document.metadata)
            source_metadata["content_sha256"] = content_digest
            source_metadata.setdefault("approval_status", "approved")
            source_metadata.setdefault("language", "en")
            for chunk, vector in zip(chunks, vectors):
                rows.append(
                    KnowledgeChunk(
                        document_id=document.document_id,
                        source_type=document.source_type,
                        source_id=document.source_id,
                        chunk_index=chunk.index,
                        title=sanitized_title,
                        content=chunk.text,
                        content_hash=hashlib.sha256(
                            chunk.text.encode("utf-8")
                        ).hexdigest(),
                        embedding=vector,
                        embedding_dimension=len(vector),
                        embedding_model=model_name,
                        model_version=model_version,
                        source_metadata=dict(source_metadata),
                    )
                )

        # Embedding happens before deleting old rows, so an embedder failure
        # leaves the previous chunks untouched.
        delete_document_chunks(db, document.document_id)
        if rows:
            db.add_all(rows)
        if commit:
            try:
                db.commit()
            except Exception:
                db.rollback()
                raise
        else:
            db.flush()
        if seen_hashes is not None and chunks:
            seen_hashes.add(content_digest)
        return len(rows)


def reindex_knowledge_base(
    db: Session,
    embedder: Any,
    *,
    manifest_path: str | Path | None = None,
    include_curated: bool = True,
    include_reports: bool = True,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    overlap_chars: int = DEFAULT_OVERLAP,
) -> ReindexResult:
    """Reindex curated documents and currently approved community reports."""
    if not include_curated and not include_reports:
        raise ValueError("at least one source group must be enabled")
    service = KnowledgeIngestionService(
        chunk_size=chunk_size, overlap_chars=overlap_chars
    )

    curated_docs = (
        load_curated_documents(manifest_path) if include_curated else []
    )
    report_docs = (
        documents_from_approved_reports(db) if include_reports else []
    )

    chunks_written = 0
    duplicates_skipped = 0
    seen_hashes: set[str] = set()
    for document in [*curated_docs, *report_docs]:
        written = service.ingest_document(
            db,
            document,
            embedder,
            commit=True,
            seen_hashes=seen_hashes,
        )
        chunks_written += written
        if written == 0 and sanitize_ai_text(document.content):
            duplicates_skipped += 1

    stale_removed = 0
    if include_curated:
        stale_removed += purge_stale_curated_chunks(
            db, [doc.document_id for doc in curated_docs]
        )
    if include_reports:
        stale_removed += purge_stale_report_chunks(
            db, [doc.source_id for doc in report_docs]
        )
    if include_curated or include_reports:
        db.commit()

    return ReindexResult(
        documents_indexed=len(curated_docs) + len(report_docs),
        curated_documents=len(curated_docs),
        approved_reports=len(report_docs),
        chunks_written=chunks_written,
        stale_chunks_removed=stale_removed,
        duplicates_skipped=duplicates_skipped,
    )


def index_approved_report(
    db: Session,
    report: Report,
    embedder: Any = None,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    overlap_chars: int = DEFAULT_OVERLAP,
) -> int:
    """Index one currently approved community report (best-effort caller).

    Raises SourceNotAllowedError for non-approved reports. Used right after
    admin approval so new approved reports become retrievable without waiting
    for a full reindex.
    """
    if embedder is None:
        embedder = build_embedding_service()
    service = KnowledgeIngestionService(
        chunk_size=chunk_size, overlap_chars=overlap_chars
    )
    return service.ingest_document(db, document_from_report(report), embedder)
