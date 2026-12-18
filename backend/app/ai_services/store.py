"""Database helpers for knowledge chunks.

The read helper enforces visibility at query time: a community report chunk
is only returned while its report still exists and is still approved.
"""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import and_, or_
from sqlalchemy.orm import Session

from app.models.db_models import KnowledgeChunk, Report

from .documents import APPROVED_REPORT, CURATED_DOCUMENT


def delete_document_chunks(db: Session, document_id: str) -> int:
    """Delete all stored chunks for one document (no commit)."""
    return (
        db.query(KnowledgeChunk)
        .filter(KnowledgeChunk.document_id == document_id)
        .delete(synchronize_session=False)
    )


def purge_stale_report_chunks(db: Session, approved_report_ids: Iterable[str]) -> int:
    """Remove chunks whose approved report is no longer in the approved set."""
    ids = list(approved_report_ids)
    query = db.query(KnowledgeChunk).filter(
        KnowledgeChunk.source_type == APPROVED_REPORT
    )
    if ids:
        query = query.filter(KnowledgeChunk.source_id.notin_(ids))
    return query.delete(synchronize_session=False)


def purge_stale_curated_chunks(
    db: Session, curated_document_ids: Iterable[str]
) -> int:
    """Remove chunks for curated documents no longer present in the manifest."""
    ids = list(curated_document_ids)
    query = db.query(KnowledgeChunk).filter(
        KnowledgeChunk.source_type == CURATED_DOCUMENT
    )
    if ids:
        query = query.filter(KnowledgeChunk.document_id.notin_(ids))
    return query.delete(synchronize_session=False)


def get_retrievable_chunks(
    db: Session,
    *,
    source_type: str | None = None,
    source_id: str | None = None,
    document_id: str | None = None,
) -> list[KnowledgeChunk]:
    """Return only chunks that are allowed to be retrieved.

    Curated documents are retrievable. Community report chunks are retrievable
    only when a matching report row currently has ``status == "approved"``;
    pending and rejected reports are excluded even if stale chunks exist.
    """
    approved_report_exists = (
        db.query(Report.id)
        .filter(Report.id == KnowledgeChunk.source_id, Report.status == "approved")
        .exists()
    )
    visible = or_(
        KnowledgeChunk.source_type == CURATED_DOCUMENT,
        and_(KnowledgeChunk.source_type == APPROVED_REPORT, approved_report_exists),
    )
    query = db.query(KnowledgeChunk).filter(visible)
    if source_type is not None:
        query = query.filter(KnowledgeChunk.source_type == source_type)
    if source_id is not None:
        query = query.filter(KnowledgeChunk.source_id == source_id)
    if document_id is not None:
        query = query.filter(KnowledgeChunk.document_id == document_id)
    return query.order_by(
        KnowledgeChunk.document_id, KnowledgeChunk.chunk_index
    ).all()
