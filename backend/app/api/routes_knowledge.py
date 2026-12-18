"""Admin-only knowledge-base status and reindex endpoints."""

from __future__ import annotations

import logging
from collections import Counter
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.ai_services.documents import APPROVED_REPORT, CURATED_DOCUMENT
from app.ai_services.embeddings import build_embedding_service
from app.ai_services.ingestion import reindex_knowledge_base
from app.ai_services.store import get_retrievable_chunks
from app.api.deps import require_admin
from app.core.database import get_db
from app.models.db_models import KnowledgeChunk, User
from app.schemas.knowledge import (
    KnowledgeReindexOut,
    KnowledgeStatusOut,
    StoredEmbeddingModelOut,
)

router = APIRouter()
logger = logging.getLogger("scamshield.ai")

KNOWLEDGE_UNAVAILABLE_MSG = "Knowledge embedding service is not available right now."
KNOWLEDGE_REINDEX_FAILED_MSG = "Knowledge base reindex failed."
KNOWLEDGE_OPTIONS_MSG = "Choose either curated_only or reports_only, not both."


def get_knowledge_embedder() -> Any | None:
    """Use the same configured embedder as ingestion and retrieval."""
    try:
        return build_embedding_service()
    except Exception as exc:
        logger.warning(
            "Knowledge embedding service unavailable (error_type=%s)",
            type(exc).__name__,
        )
        return None


def _embedder_identity(embedder: Any) -> tuple[str, str, str]:
    describe = getattr(embedder, "describe", None)
    backend = "unknown"
    if callable(describe):
        try:
            info = describe()
            if isinstance(info, dict) and isinstance(info.get("backend"), str):
                backend = info["backend"]
        except Exception:
            backend = "unknown"
    elif getattr(embedder, "config", None) is not None:
        config_backend = getattr(embedder.config, "backend", None)
        if isinstance(config_backend, str) and config_backend:
            backend = config_backend
    model_name = getattr(embedder, "model_name", None)
    model_version = getattr(embedder, "model_version", None)
    return (
        model_name if isinstance(model_name, str) and model_name else "unavailable",
        (
            model_version
            if isinstance(model_version, str) and model_version
            else "unknown"
        ),
        backend or "unknown",
    )


@router.get("/api/admin/knowledge/status", response_model=KnowledgeStatusOut)
def knowledge_status(
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
    embedder: Any | None = Depends(get_knowledge_embedder),
):
    total_chunks = int(db.query(KnowledgeChunk).count())
    visible = get_retrievable_chunks(db)
    searchable_chunks = len(visible)
    curated_documents = len(
        {
            chunk.document_id
            for chunk in visible
            if chunk.source_type == CURATED_DOCUMENT
        }
    )
    approved_reports = len(
        {
            chunk.source_id
            for chunk in visible
            if chunk.source_type == APPROVED_REPORT
        }
    )
    model_counts: Counter[tuple[str, str]] = Counter(
        (
            chunk.embedding_model or "unknown",
            chunk.model_version or "unknown",
        )
        for chunk in visible
    )
    stored_models = [
        StoredEmbeddingModelOut(
            model_name=name,
            model_version=version,
            chunks=count,
        )
        for (name, version), count in sorted(model_counts.items())
    ]

    if embedder is None:
        configured_model = "unavailable"
        configured_version = "unknown"
        configured_backend = "unavailable"
        needs_reindex = True
    else:
        (
            configured_model,
            configured_version,
            configured_backend,
        ) = _embedder_identity(embedder)
        needs_reindex = searchable_chunks == 0 or any(
            model.model_name != configured_model
            or model.model_version != configured_version
            for model in stored_models
        )

    return KnowledgeStatusOut(
        total_chunks=total_chunks,
        searchable_chunks=searchable_chunks,
        stale_chunks=max(0, total_chunks - searchable_chunks),
        document_count=len({chunk.document_id for chunk in visible}),
        curated_documents=curated_documents,
        approved_reports=approved_reports,
        stored_models=stored_models,
        configured_model=configured_model,
        configured_version=configured_version,
        configured_backend=configured_backend,
        needs_reindex=needs_reindex,
    )


@router.post("/api/admin/knowledge/reindex", response_model=KnowledgeReindexOut)
def knowledge_reindex(
    curated_only: bool = False,
    reports_only: bool = False,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
    embedder: Any | None = Depends(get_knowledge_embedder),
):
    if curated_only and reports_only:
        raise HTTPException(status_code=422, detail=KNOWLEDGE_OPTIONS_MSG)
    if embedder is None:
        raise HTTPException(status_code=503, detail=KNOWLEDGE_UNAVAILABLE_MSG)
    try:
        result = reindex_knowledge_base(
            db,
            embedder,
            include_curated=not reports_only,
            include_reports=not curated_only,
        )
    except Exception as exc:
        try:
            db.rollback()
        except Exception:  # nosec B110 - rollback must not mask the error reply
            pass
        logger.warning(
            "Knowledge base reindex failed (error_type=%s)",
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=503, detail=KNOWLEDGE_REINDEX_FAILED_MSG
        ) from None

    model_name, model_version, backend = _embedder_identity(embedder)
    return KnowledgeReindexOut(
        documents_indexed=result.documents_indexed,
        curated_documents=result.curated_documents,
        approved_reports=result.approved_reports,
        chunks_written=result.chunks_written,
        stale_chunks_removed=result.stale_chunks_removed,
        duplicates_skipped=result.duplicates_skipped,
        embedding_model=model_name,
        embedding_version=model_version,
        embedding_backend=backend,
    )
