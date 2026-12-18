"""Admin-only knowledge status/reindex route tests."""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from app.ai_services.lexical_embeddings import LexicalEmbeddingService
from app.api.routes_explain import get_explanation_embedder, get_llm_provider
from app.api.routes_knowledge import (
    KNOWLEDGE_OPTIONS_MSG,
    KNOWLEDGE_REINDEX_FAILED_MSG,
    KNOWLEDGE_UNAVAILABLE_MSG,
    get_knowledge_embedder,
)
from app.api.routes_scan import get_fetch_function
from app.core.database import get_db
from app.core.security import hash_password
from app.main import app
from app.models.db_models import KnowledgeChunk, Report, User


@pytest.fixture()
def api_db():
    from tests.db_helper import make_test_engine, make_testing_session

    engine = make_test_engine()
    TestingSession = make_testing_session(engine)

    def _override():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override
    try:
        yield TestingSession
    finally:
        for dependency in (
            get_db,
            get_knowledge_embedder,
            get_explanation_embedder,
            get_llm_provider,
            get_fetch_function,
        ):
            app.dependency_overrides.pop(dependency, None)
        engine.dispose()


def _create_user(Session, email, role="user"):
    db = Session()
    try:
        user = User(
            email=email,
            password_hash=hash_password("longpassword1"),
            role=role,
            is_active=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user.id
    finally:
        db.close()


def _login_client(email):
    client = TestClient(app)
    response = client.post(
        "/api/auth/login",
        json={"email": email, "password": "longpassword1"},
    )
    assert response.status_code == 200, response.text
    return client


def test_admin_knowledge_routes_require_admin(api_db):
    _create_user(api_db, "normal@example.com", "user")
    _create_user(api_db, "admin@example.com", "admin")
    app.dependency_overrides[get_knowledge_embedder] = (
        lambda: LexicalEmbeddingService()
    )

    anon = TestClient(app)
    assert anon.get("/api/admin/knowledge/status").status_code == 401
    assert anon.post("/api/admin/knowledge/reindex").status_code == 401

    normal = _login_client("normal@example.com")
    assert normal.get("/api/admin/knowledge/status").status_code == 403
    assert normal.post("/api/admin/knowledge/reindex").status_code == 403

    admin = _login_client("admin@example.com")
    assert admin.get("/api/admin/knowledge/status").status_code == 200


def test_admin_knowledge_status_and_reindex(api_db):
    _create_user(api_db, "admin@example.com", "admin")
    app.dependency_overrides[get_knowledge_embedder] = (
        lambda: LexicalEmbeddingService()
    )
    admin = _login_client("admin@example.com")

    before = admin.get("/api/admin/knowledge/status")
    assert before.status_code == 200, before.text
    before_body = before.json()
    assert before_body["total_chunks"] == 0
    assert before_body["searchable_chunks"] == 0
    assert before_body["needs_reindex"] is True
    assert before_body["configured_model"] == "scamshield-hashing-v1"
    assert before_body["configured_version"] == "1"
    assert before_body["configured_backend"] == "lexical"

    reindexed = admin.post(
        "/api/admin/knowledge/reindex",
        params={"curated_only": "true"},
    )
    assert reindexed.status_code == 200, reindexed.text
    reindex_body = reindexed.json()
    assert reindex_body["curated_documents"] == 7
    assert reindex_body["approved_reports"] == 0
    assert reindex_body["chunks_written"] > 7
    assert reindex_body["embedding_model"] == "scamshield-hashing-v1"
    assert reindex_body["embedding_version"] == "1"
    assert reindex_body["embedding_backend"] == "lexical"

    after = admin.get("/api/admin/knowledge/status")
    assert after.status_code == 200
    after_body = after.json()
    assert after_body["total_chunks"] == reindex_body["chunks_written"]
    assert after_body["searchable_chunks"] == reindex_body["chunks_written"]
    assert after_body["stale_chunks"] == 0
    assert after_body["document_count"] == 7
    assert after_body["curated_documents"] == 7
    assert after_body["approved_reports"] == 0
    assert after_body["needs_reindex"] is False
    assert after_body["stored_models"] == [
        {
            "model_name": "scamshield-hashing-v1",
            "model_version": "1",
            "chunks": reindex_body["chunks_written"],
        }
    ]

    invalid = admin.post(
        "/api/admin/knowledge/reindex",
        params={"curated_only": "true", "reports_only": "true"},
    )
    assert invalid.status_code == 422
    assert invalid.json() == {"detail": KNOWLEDGE_OPTIONS_MSG}


def test_admin_knowledge_reindex_reports_only_and_unavailable_embedder(api_db):
    _create_user(api_db, "admin@example.com", "admin")
    db = api_db()
    try:
        approved = Report(
            scam_type="phishing",
            content="Approved report about a fake KYC link.",
            status="approved",
        )
        pending = Report(
            scam_type="phishing",
            content="Pending report must not be indexed.",
            status="pending",
        )
        db.add_all([approved, pending])
        db.commit()
        db.refresh(approved)
        approved_id = approved.id
    finally:
        db.close()

    app.dependency_overrides[get_knowledge_embedder] = (
        lambda: LexicalEmbeddingService()
    )
    admin = _login_client("admin@example.com")
    response = admin.post(
        "/api/admin/knowledge/reindex",
        params={"reports_only": "true"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["curated_documents"] == 0
    assert body["approved_reports"] == 1
    assert body["chunks_written"] >= 1

    db = api_db()
    try:
        chunks = db.query(KnowledgeChunk).all()
        assert chunks
        assert {chunk.source_id for chunk in chunks} == {approved_id}
    finally:
        db.close()

    status = admin.get("/api/admin/knowledge/status").json()
    assert status["approved_reports"] == 1
    assert status["curated_documents"] == 0

    app.dependency_overrides[get_knowledge_embedder] = lambda: None
    unavailable = admin.post("/api/admin/knowledge/reindex")
    assert unavailable.status_code == 503
    assert unavailable.json() == {"detail": KNOWLEDGE_UNAVAILABLE_MSG}
    status = admin.get("/api/admin/knowledge/status").json()
    assert status["configured_backend"] == "unavailable"
    assert status["needs_reindex"] is True


def test_admin_knowledge_reindex_failure_is_generic_and_logged_safely(
    api_db, monkeypatch, caplog
):
    _create_user(api_db, "admin@example.com", "admin")
    app.dependency_overrides[get_knowledge_embedder] = (
        lambda: LexicalEmbeddingService()
    )
    admin = _login_client("admin@example.com")

    def fail(*args, **kwargs):
        raise RuntimeError("SECRET DATABASE PATH C:\\private\\scamshield.db")

    monkeypatch.setattr("app.api.routes_knowledge.reindex_knowledge_base", fail)
    with caplog.at_level(logging.WARNING, logger="scamshield.ai"):
        response = admin.post("/api/admin/knowledge/reindex")
    assert response.status_code == 503
    assert response.json() == {"detail": KNOWLEDGE_REINDEX_FAILED_MSG}
    assert "SECRET" not in response.text
    assert "SECRET" not in caplog.text
    assert "Knowledge base reindex failed" in caplog.text
    assert "error_type=RuntimeError" in caplog.text
