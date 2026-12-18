"""Tests for knowledge-base ingestion, visibility gating, and reindexing.

All embeddings are deterministic fake vectors; no model is downloaded.
"""

from __future__ import annotations

import hashlib
import uuid

import pytest
import yaml

from app.ai_services import (
    APPROVED_REPORT,
    CURATED_DOCUMENT,
    EmbeddingOutputError,
    KnowledgeDocument,
    KnowledgeIngestionService,
    SourceNotAllowedError,
    documents_from_approved_reports,
    get_retrievable_chunks,
    reindex_knowledge_base,
    report_document_id,
)
from app.models.db_models import KnowledgeChunk, Report, Scan


class FakeEmbedder:
    def __init__(
        self,
        model_name: str = "fake-embedder",
        model_version: str = "test-v1",
        dimension: int = 3,
    ):
        self.model_name = model_name
        self.model_version = model_version
        self.dimension = dimension
        self.batches: list[list[str]] = []

    def embed_texts(self, texts):
        items = list(texts)
        self.batches.append(items)
        return [
            [float(len(text))] + [0.5] * (self.dimension - 1)
            for text in items
        ]


class BadEmbedder(FakeEmbedder):
    def embed_texts(self, texts):
        self.batches.append(list(texts))
        return []  # wrong number of vectors


@pytest.fixture()
def db():
    from tests.db_helper import make_test_engine, make_testing_session

    engine = make_test_engine()
    TestingSession = make_testing_session(engine)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _make_report(db, content: str, status: str, **kwargs) -> Report:
    report = Report(
        scam_type=kwargs.pop("scam_type", "phishing"),
        content=content,
        status=status,
        **kwargs,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report


def _write_manifest(tmp_path, entries):
    path = tmp_path / "manifest.yaml"
    path.write_text(
        yaml.safe_dump({"version": "1", "documents": entries}),
        encoding="utf-8",
    )
    return path


def _curated_entry(tmp_path, document_id="curated-test", content="Curated safety text."):
    doc = tmp_path / "curated" / f"{document_id}.md"
    doc.parent.mkdir(parents=True, exist_ok=True)
    doc.write_text(content, encoding="utf-8")
    return {
        "document_id": document_id,
        "title": f"Curated {document_id}",
        "path": f"curated/{document_id}.md",
        "publisher": "ScamShield",
        "source_url": "https://www.cybercrime.gov.in/",
        "version": "1",
        "tags": ["test"],
    }


def test_reindex_indexes_only_approved_reports_and_redacts_pii(db):
    approved = _make_report(
        db,
        "Call 9876543210. Pay scammer@okhdfc with card 4111 1111 1111 1111 "
        "and OTP 4321.",
        "approved",
        reported_value_type="upi",
    )
    pending = _make_report(db, "Pending secret content", "pending")
    rejected = _make_report(db, "Rejected secret content", "rejected")
    scan = Scan(
        id=str(uuid.uuid4()),
        input_type="message",
        input_hash="a" * 64,
        raw_input="arbitrary user scan text",
        risk_score=10,
        verdict="safe",
        summary="",
    )
    db.add(scan)
    db.commit()

    embedder = FakeEmbedder()
    result = reindex_knowledge_base(
        db, embedder, include_curated=False, include_reports=True
    )

    assert result.documents_indexed == 1
    assert result.approved_reports == 1
    assert result.curated_documents == 0
    assert result.chunks_written == 1
    assert result.stale_chunks_removed == 0

    chunks = db.query(KnowledgeChunk).all()
    assert len(chunks) == 1
    chunk = chunks[0]
    assert chunk.document_id == report_document_id(approved.id)
    assert chunk.source_type == APPROVED_REPORT
    assert chunk.source_id == approved.id
    assert chunk.source_id not in {pending.id, rejected.id, scan.id}
    assert chunk.chunk_index == 0
    assert chunk.title == "Approved phishing report"
    assert chunk.embedding_model == "fake-embedder"
    assert chunk.model_version == "test-v1"
    assert chunk.embedding_dimension == 3
    assert chunk.embedding == [float(len(chunk.content)), 0.5, 0.5]
    assert all(isinstance(value, float) for value in chunk.embedding)
    assert chunk.content_hash == hashlib.sha256(chunk.content.encode()).hexdigest()
    assert chunk.created_at is not None
    assert chunk.updated_at is not None

    assert "[REDACTED]" in chunk.content
    for raw_pii in (
        "9876543210",
        "scammer@okhdfc",
        "4111 1111 1111 1111",
        "4321",
    ):
        assert raw_pii not in chunk.content
        assert all(raw_pii not in text for text in embedder.batches[0])

    metadata = chunk.source_metadata
    assert metadata["approval_status"] == "approved"
    assert metadata["report_id"] == approved.id
    assert metadata["scam_type"] == "phishing"
    assert metadata["reported_value_type"] == "upi"
    assert metadata["source"] == "community_report"
    assert "reporter_key" not in metadata and "user_id" not in metadata

    assert get_retrievable_chunks(db) == [chunks[0]]
    assert (
        db.query(KnowledgeChunk)
        .filter(KnowledgeChunk.source_id.in_([pending.id, rejected.id]))
        .count()
        == 0
    )


def test_ingestion_removes_credentials_url_secrets_and_emails_before_embedding(db):
    report = _make_report(
        db,
        "Contact victim@example.com, password: hunter2, or visit "
        "evil.xyz/pay?session=supersecret and https://bank.example/kyc?token=leak.",
        "approved",
    )
    embedder = FakeEmbedder()

    result = reindex_knowledge_base(
        db, embedder, include_curated=False, include_reports=True
    )
    assert result.documents_indexed == 1
    chunk = db.query(KnowledgeChunk).one()
    assert chunk.source_id == report.id
    for secret in (
        "victim@example.com",
        "hunter2",
        "session=supersecret",
        "supersecret",
        "token=leak",
    ):
        assert secret not in chunk.content
        assert all(secret not in text for text in embedder.batches[0])
    assert "evil.xyz/pay" in chunk.content
    assert "https://bank.example/kyc" in chunk.content
    assert "[REDACTED]" in chunk.content


def test_pending_and_rejected_reports_are_never_retrieved_even_if_stale(db):
    approved = _make_report(db, "Approved report content", "approved")
    pending = _make_report(db, "Pending report content", "pending")
    rejected = _make_report(db, "Rejected report content", "rejected")

    embedder = FakeEmbedder()
    reindex_knowledge_base(
        db, embedder, include_curated=False, include_reports=True
    )
    assert db.query(KnowledgeChunk).count() == 1
    assert len(get_retrievable_chunks(db)) == 1

    # Simulate a stale chunk left behind for a non-approved report.
    db.add(
        KnowledgeChunk(
            document_id="stale-pending-document",
            source_type=APPROVED_REPORT,
            source_id=pending.id,
            chunk_index=0,
            title="Stale",
            content="Pending content must never be retrieved",
            content_hash="b" * 64,
            embedding=[0.1, 0.2],
            embedding_dimension=2,
            embedding_model="fake-embedder",
            model_version="test-v1",
            source_metadata={"approval_status": "pending"},
        )
    )
    db.commit()
    assert db.query(KnowledgeChunk).count() == 2
    visible = get_retrievable_chunks(db)
    assert [chunk.source_id for chunk in visible] == [approved.id]

    # Changing an approved report to rejected hides it immediately.
    approved_row = db.get(Report, approved.id)
    assert approved_row is not None
    approved_row.status = "rejected"
    db.commit()
    assert db.query(KnowledgeChunk).count() == 2
    assert get_retrievable_chunks(db) == []
    assert get_retrievable_chunks(db, source_type=APPROVED_REPORT) == []

    result = reindex_knowledge_base(
        db, embedder, include_curated=False, include_reports=True
    )
    assert result.approved_reports == 0
    assert result.chunks_written == 0
    assert result.stale_chunks_removed == 2
    assert db.query(KnowledgeChunk).count() == 0
    assert get_retrievable_chunks(db) == []


def test_documents_from_approved_reports_only_returns_approved(db):
    approved = _make_report(db, "Approved", "approved")
    _make_report(db, "Pending", "pending")
    _make_report(db, "Rejected", "rejected")

    documents = documents_from_approved_reports(db)
    assert [doc.source_id for doc in documents] == [approved.id]
    assert documents[0].source_type == APPROVED_REPORT
    assert documents[0].document_id == report_document_id(approved.id)
    assert documents[0].metadata["report_id"] == approved.id


def test_ingest_document_rejects_unapproved_scan_and_uncurated_sources(db):
    pending = _make_report(db, "Pending", "pending")
    rejected = _make_report(db, "Rejected", "rejected")
    service = KnowledgeIngestionService()
    embedder = FakeEmbedder()

    def doc(source_type, source_id, metadata=None, document_id="doc-1"):
        return KnowledgeDocument(
            document_id=document_id,
            source_type=source_type,
            source_id=source_id,
            title="Test",
            content="Some content",
            metadata=metadata or {},
        )

    for report in (pending, rejected):
        with pytest.raises(SourceNotAllowedError):
            service.ingest_document(
                db,
                doc(APPROVED_REPORT, report.id, {"approval_status": "approved"}),
                embedder,
            )

    with pytest.raises(SourceNotAllowedError):
        service.ingest_document(
            db, doc(APPROVED_REPORT, "missing-report"), embedder
        )
    with pytest.raises(SourceNotAllowedError):
        service.ingest_document(db, doc("scan", "scan-1"), embedder)
    with pytest.raises(SourceNotAllowedError):
        service.ingest_document(
            db, doc(CURATED_DOCUMENT, "curated-doc", {"curation": "manual"}), embedder
        )
    with pytest.raises(SourceNotAllowedError):
        service.ingest_document(
            db,
            doc(
                CURATED_DOCUMENT,
                "different-id",
                {"curation": "explicit_manifest"},
            ),
            embedder,
        )

    assert db.query(KnowledgeChunk).count() == 0
    assert embedder.batches == []


def test_curated_documents_ingest_and_redact_pii(db, tmp_path):
    entry = _curated_entry(
        tmp_path,
        document_id="curated-pii-doc",
        content="Call 9876543210 or scammer@okhdfc for urgent help.",
    )
    manifest = _write_manifest(tmp_path, [entry])
    embedder = FakeEmbedder()

    result = reindex_knowledge_base(
        db,
        embedder,
        manifest_path=manifest,
        include_curated=True,
        include_reports=False,
    )
    assert result.curated_documents == 1
    assert result.approved_reports == 0
    assert result.documents_indexed == 1
    assert result.chunks_written == 1

    chunk = db.query(KnowledgeChunk).one()
    assert chunk.source_type == CURATED_DOCUMENT
    assert chunk.source_id == "curated-pii-doc"
    assert chunk.document_id == "curated-pii-doc"
    assert chunk.source_metadata["curation"] == "explicit_manifest"
    assert chunk.source_metadata["publisher"] == "ScamShield"
    assert chunk.source_metadata["source_url"].startswith("https://")
    assert "[REDACTED]" in chunk.content
    assert "9876543210" not in chunk.content
    assert "scammer@okhdfc" not in chunk.content
    assert all("9876543210" not in text for text in embedder.batches[0])
    assert all("scammer@okhdfc" not in text for text in embedder.batches[0])
    assert chunk.embedding_model == "fake-embedder"
    assert chunk.model_version == "test-v1"
    assert get_retrievable_chunks(db) == [chunk]


def test_default_curated_corpus_reindexes(db):
    embedder = FakeEmbedder()
    result = reindex_knowledge_base(
        db, embedder, include_curated=True, include_reports=False
    )
    assert result.curated_documents == 7
    assert result.approved_reports == 0
    assert result.chunks_written > 3
    chunks = db.query(KnowledgeChunk).all()
    assert len(chunks) == result.chunks_written
    assert {chunk.source_type for chunk in chunks} == {CURATED_DOCUMENT}
    assert len(get_retrievable_chunks(db)) == len(chunks)


def test_reindex_is_idempotent_and_updates_model_version(db):
    report = _make_report(db, "warning signs " * 200, "approved")
    embedder_v1 = FakeEmbedder(model_version="test-v1", dimension=3)

    first = reindex_knowledge_base(
        db, embedder_v1, include_curated=False, include_reports=True
    )
    assert first.documents_indexed == 1
    assert first.chunks_written > 1
    count = db.query(KnowledgeChunk).count()
    assert count == first.chunks_written

    second = reindex_knowledge_base(
        db, embedder_v1, include_curated=False, include_reports=True
    )
    assert second.documents_indexed == 1
    assert second.chunks_written == count
    assert second.stale_chunks_removed == 0
    assert db.query(KnowledgeChunk).count() == count
    assert {
        chunk.source_id for chunk in db.query(KnowledgeChunk).all()
    } == {report.id}

    embedder_v2 = FakeEmbedder(model_version="test-v2", dimension=4)
    third = reindex_knowledge_base(
        db, embedder_v2, include_curated=False, include_reports=True
    )
    assert third.chunks_written == count
    chunks = db.query(KnowledgeChunk).all()
    assert len(chunks) == count
    assert {chunk.model_version for chunk in chunks} == {"test-v2"}
    assert {chunk.embedding_dimension for chunk in chunks} == {4}
    assert all(len(chunk.embedding) == 4 for chunk in chunks)


def test_failed_embedding_keeps_previous_chunks(db):
    report = _make_report(db, "Original approved content", "approved")
    good = FakeEmbedder()
    reindex_knowledge_base(
        db, good, include_curated=False, include_reports=True
    )
    before = db.query(KnowledgeChunk).one()
    old_content = before.content
    old_model = before.model_version

    with pytest.raises(EmbeddingOutputError):
        reindex_knowledge_base(
            db, BadEmbedder(), include_curated=False, include_reports=True
        )

    db.expire_all()
    rows = db.query(KnowledgeChunk).all()
    assert len(rows) == 1
    assert rows[0].source_id == report.id
    assert rows[0].content == old_content
    assert rows[0].model_version == old_model


def test_removed_curated_document_chunks_are_purged(db, tmp_path):
    entry = _curated_entry(tmp_path, document_id="curated-old")
    manifest = _write_manifest(tmp_path, [entry])
    embedder = FakeEmbedder()
    first = reindex_knowledge_base(
        db,
        embedder,
        manifest_path=manifest,
        include_curated=True,
        include_reports=False,
    )
    assert first.chunks_written > 0
    assert db.query(KnowledgeChunk).count() == first.chunks_written

    _write_manifest(tmp_path, [])
    second = reindex_knowledge_base(
        db,
        embedder,
        manifest_path=manifest,
        include_curated=True,
        include_reports=False,
    )
    assert second.curated_documents == 0
    assert second.chunks_written == 0
    assert second.stale_chunks_removed == first.chunks_written
    assert db.query(KnowledgeChunk).count() == 0


def test_reindex_requires_at_least_one_source_group(db):
    with pytest.raises(ValueError):
        reindex_knowledge_base(
            db, FakeEmbedder(), include_curated=False, include_reports=False
        )
