"""Unit tests for exact, semantic and campaign retrieval with fake embedders."""

from __future__ import annotations

import hashlib
import logging
import uuid

import pytest

from app.ai_services.documents import APPROVED_REPORT, CURATED_DOCUMENT
from app.ai_services.embeddings import EmbeddingConfig, build_embedding_service
from app.ai_services.ingestion import reindex_knowledge_base
from app.ai_services.retrieval import (
    RetrievalConfig,
    retrieve_knowledge_for_scan,
)
from app.models.db_models import (
    Campaign,
    Indicator,
    KnowledgeChunk,
    Report,
    Scan,
    ScanFinding,
)
from app.services.upi_analyzer import mask_upi, normalize_upi


class FakeEmbedder:
    model_name = "fake-embedder"
    model_version = "test-v1"

    def __init__(self, vector=(1.0, 0.0), fail: bool = False):
        self.vector = list(vector)
        self.fail = fail
        self.queries: list[str] = []

    def embed_text(self, text: str):
        self.queries.append(text)
        if self.fail:
            raise RuntimeError("fake embedding failure")
        return list(self.vector)

    def embed_texts(self, texts):
        return [self.embed_text(text) for text in texts]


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


def _make_scan(
    db,
    *,
    input_type="url",
    raw_input="https://evil.xyz/login",
    findings=(("SUSPICIOUS_TLD", 15, "This link ends with a risky suffix."),),
    input_hash=None,
    redirect_chain=None,
):
    scan_id = str(uuid.uuid4())
    raw = raw_input
    digest = input_hash or hashlib.sha256(
        raw.strip().lower().encode("utf-8")
    ).hexdigest()
    scan = Scan(
        id=scan_id,
        input_type=input_type,
        input_hash=digest,
        raw_input=raw,
        risk_score=60,
        verdict="suspicious",
        summary="Some warning signs were found.",
        redirect_chain=list(redirect_chain or []),
        notes=[],
    )
    db.add(scan)
    db.flush()
    for code, severity, explanation in findings:
        db.add(
            ScanFinding(
                scan_id=scan_id,
                rule_code=code,
                severity=severity,
                explanation=explanation,
            )
        )
    db.commit()
    db.refresh(scan)
    return scan


def _make_campaign(db, *, title, scam_type, report_count=2):
    campaign = Campaign(
        title=title,
        scam_type=scam_type,
        report_count=report_count,
    )
    db.add(campaign)
    db.commit()
    db.refresh(campaign)
    return campaign


def _make_indicator(db, *, indicator_type, value, source="community", campaign=None):
    indicator = Indicator(
        type=indicator_type,
        value=value,
        confidence=80,
        source=source,
        campaign_id=campaign.id if campaign is not None else None,
    )
    db.add(indicator)
    db.commit()
    db.refresh(indicator)
    return indicator


def _make_report(db, *, status="approved", campaign_id=None, content="Report text"):
    report = Report(
        scam_type="phishing",
        content=content,
        status=status,
        campaign_id=campaign_id,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report


def _make_chunk(
    db,
    *,
    document_id,
    source_type,
    source_id,
    title,
    content,
    embedding,
    metadata=None,
):
    chunk = KnowledgeChunk(
        document_id=document_id,
        source_type=source_type,
        source_id=source_id,
        chunk_index=0,
        title=title,
        content=content,
        content_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        embedding=list(embedding),
        embedding_dimension=len(embedding),
        embedding_model="fake-embedder",
        model_version="test-v1",
        source_metadata=dict(metadata or {}),
    )
    db.add(chunk)
    db.commit()
    db.refresh(chunk)
    return chunk


def test_exact_domain_indicator_campaign_and_reference_attribution(db):
    campaign = _make_campaign(
        db,
        title="Phishing campaign targeting evil.xyz",
        scam_type="phishing",
        report_count=3,
    )
    _make_indicator(
        db,
        indicator_type="domain",
        value="evil.xyz",
        campaign=campaign,
    )
    _make_indicator(
        db,
        indicator_type="domain",
        value="manual-only.example",
        source="manual",
    )
    _make_indicator(
        db,
        indicator_type="domain",
        value="unrelated.example",
    )
    scan = _make_scan(
        db,
        raw_input="https://login.evil.xyz/verify?token=supersecret",
        redirect_chain=["https://manual-only.example/path"],
    )

    result = retrieve_knowledge_for_scan(db, scan, None)

    assert len(result.indicators) == 1
    assert result.indicators[0].indicator_type == "domain"
    assert result.indicators[0].display_value == "evil.xyz"
    assert result.indicators[0].campaign_id == campaign.id
    assert result.indicators[0].reference_id == "S1"
    assert len(result.campaigns) == 1
    assert result.campaigns[0].campaign_id == campaign.id
    assert result.campaigns[0].match_reason == "exact_indicator"
    assert result.campaigns[0].title == "Phishing campaign targeting evil.xyz"
    assert [ref.source_type for ref in result.references] == [
        "community_indicator",
        "campaign",
    ]
    assert result.references[0].source_id == str(result.indicators[0].indicator_id)
    assert result.evidence_sufficient is True
    assert "supersecret" not in repr(result)


def test_upi_exact_indicator_uses_scan_hash_and_never_exposes_full_upi(db):
    full_upi = "scammer@okhdfc"
    normalized = normalize_upi(full_upi)
    campaign = _make_campaign(
        db,
        title=f"UPI fraud campaign targeting {mask_upi(normalized)}",
        scam_type="upi_fraud",
        report_count=1,
    )
    _make_indicator(
        db,
        indicator_type="upi",
        value=normalized,
        campaign=campaign,
    )
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    scan = _make_scan(
        db,
        input_type="upi",
        raw_input=mask_upi(normalized),
        findings=(),
        input_hash=digest,
    )

    result = retrieve_knowledge_for_scan(db, scan, None)

    assert len(result.indicators) == 1
    assert result.indicators[0].display_value == mask_upi(normalized)
    assert len(result.campaigns) == 1
    assert result.campaigns[0].campaign_id == campaign.id
    serialized = repr(result)
    assert normalized not in serialized
    assert full_upi not in serialized
    assert "sc***@okhdfc" in serialized
    assert result.evidence_sufficient is False  # no findings on this helper scan

    # A wrong hash or a masked value alone must not match the full UPI row.
    wrong_scan = _make_scan(
        db,
        input_type="upi",
        raw_input=mask_upi(normalized),
        findings=(),
        input_hash="0" * 64,
    )
    assert retrieve_knowledge_for_scan(db, wrong_scan, None).indicators == []


def test_semantic_retrieval_filters_by_score_top_k_and_visibility(db):
    _make_chunk(
        db,
        document_id="curated-high",
        source_type=CURATED_DOCUMENT,
        source_id="curated-high",
        title="High relevance guide",
        content="High relevance safety guidance.",
        embedding=[1.0, 0.0],
        metadata={"source_url": "https://example.org/guide?ref=secret"},
    )
    _make_chunk(
        db,
        document_id="curated-medium",
        source_type=CURATED_DOCUMENT,
        source_id="curated-medium",
        title="Medium relevance guide",
        content="Medium relevance safety guidance.",
        embedding=[0.6, 0.8],
    )
    _make_chunk(
        db,
        document_id="curated-low",
        source_type=CURATED_DOCUMENT,
        source_id="curated-low",
        title="Low relevance guide",
        content="Unrelated low relevance text.",
        embedding=[0.0, 1.0],
    )
    approved = _make_report(db, status="approved", content="Approved report body")
    pending = _make_report(db, status="pending", content="Pending report body")
    rejected = _make_report(db, status="rejected", content="Rejected report body")
    _make_chunk(
        db,
        document_id="approved-doc",
        source_type=APPROVED_REPORT,
        source_id=approved.id,
        title="Approved phishing report",
        content="Approved report body",
        embedding=[1.0, 0.0],
    )
    _make_chunk(
        db,
        document_id="stale-pending-doc",
        source_type=APPROVED_REPORT,
        source_id=pending.id,
        title="Pending report",
        content="PENDING SECRET MUST NOT APPEAR",
        embedding=[1.0, 0.0],
    )
    _make_chunk(
        db,
        document_id="stale-rejected-doc",
        source_type=APPROVED_REPORT,
        source_id=rejected.id,
        title="Rejected report",
        content="REJECTED SECRET MUST NOT APPEAR",
        embedding=[1.0, 0.0],
    )
    scan = _make_scan(
        db,
        raw_input="https://evil.xyz/login?token=supersecret",
    )
    embedder = FakeEmbedder([1.0, 0.0])

    result = retrieve_knowledge_for_scan(
        db,
        scan,
        embedder,
        config=RetrievalConfig(top_k=2, min_semantic_score=0.5),
    )

    assert len(embedder.queries) == 1
    assert "token=supersecret" not in embedder.queries[0]
    assert "evil.xyz/login" in embedder.queries[0]
    assert len(result.chunks) == 2
    assert all(chunk.score >= 0.5 for chunk in result.chunks)
    ids = {chunk.document_id for chunk in result.chunks}
    assert ids == {"approved-doc", "curated-high"}
    assert all("SECRET MUST NOT APPEAR" not in c.content for c in result.chunks)
    refs = {ref.source_id: ref for ref in result.references}
    assert approved.id in refs
    assert refs[approved.id].source_type == APPROVED_REPORT
    assert refs[approved.id].source_url is None
    assert refs["curated-high"].source_url == "https://example.org/guide"
    assert pending.id not in refs and rejected.id not in refs
    assert result.evidence_sufficient is True


def test_semantic_retrieval_query_sanitizes_bare_links_and_emails(db):
    _make_chunk(
        db,
        document_id="curated-high",
        source_type=CURATED_DOCUMENT,
        source_id="curated-high",
        title="High relevance guide",
        content="High relevance safety guidance.",
        embedding=[1.0, 0.0],
    )
    scan = _make_scan(
        db,
        input_type="message",
        raw_input=(
            "Email victim@example.com or check "
            "evil.xyz/pay?session=supersecret#frag now."
        ),
    )
    embedder = FakeEmbedder([1.0, 0.0])

    result = retrieve_knowledge_for_scan(db, scan, embedder)

    assert len(embedder.queries) == 1
    query = embedder.queries[0]
    assert "victim@example.com" not in query
    assert "session=" not in query
    assert "supersecret" not in query
    assert "#frag" not in query
    assert "evil.xyz/pay" in query
    assert len(result.chunks) == 1


def test_campaign_matching_uses_approved_report_link_and_scam_type_clues(db):
    linked_campaign = _make_campaign(
        db,
        title="Linked campaign",
        scam_type="phishing",
        report_count=4,
    )
    report = _make_report(db, status="approved", campaign_id=linked_campaign.id)
    _make_chunk(
        db,
        document_id="approved-linked",
        source_type=APPROVED_REPORT,
        source_id=report.id,
        title="Approved phishing report",
        content="Approved report body",
        embedding=[1.0, 0.0],
        metadata={"campaign_id": "stale-metadata-id"},
    )
    kyc_campaign = _make_campaign(
        db,
        title="Fake KYC campaign",
        scam_type="fake_kyc",
        report_count=5,
    )
    _make_campaign(
        db,
        title="Empty fake KYC campaign",
        scam_type="fake_kyc",
        report_count=0,
    )
    scan = _make_scan(
        db,
        input_type="message",
        raw_input="Your KYC will be blocked today, update immediately.",
        findings=(("ACCOUNT_THREAT", 20, "This message threatens your account."),),
    )

    result = retrieve_knowledge_for_scan(db, scan, FakeEmbedder([1.0, 0.0]))

    by_id = {match.campaign_id: match for match in result.campaigns}
    assert linked_campaign.id in by_id
    assert by_id[linked_campaign.id].match_reason == "approved_report"
    assert kyc_campaign.id in by_id
    assert by_id[kyc_campaign.id].match_reason == "similar_scam_type"
    assert len(result.campaigns) <= 3
    assert all(match.title != "Empty fake KYC campaign" for match in result.campaigns)


def test_campaign_matching_does_nothing_without_findings(db):
    _make_campaign(db, title="Phishing campaign", scam_type="phishing", report_count=5)
    scan = _make_scan(db, findings=())
    result = retrieve_knowledge_for_scan(db, scan, None)
    assert result.campaigns == []
    assert result.evidence_sufficient is False


def test_embedding_failure_degrades_to_exact_indicator_evidence(db):
    _make_indicator(db, indicator_type="domain", value="evil.xyz")
    scan = _make_scan(db)
    failing = FakeEmbedder([1.0, 0.0], fail=True)

    result = retrieve_knowledge_for_scan(db, scan, failing)

    assert len(result.indicators) == 1
    assert result.chunks == []
    assert result.evidence_sufficient is True


def test_retrieval_config_from_env_is_bounded():
    config = RetrievalConfig.from_env(
        {
            "AI_RETRIEVAL_TOP_K": "999",
            "AI_SEMANTIC_MIN_SCORE": "not-a-number",
        }
    )
    assert config.top_k == 10
    assert config.min_semantic_score == 0.25
    config = RetrievalConfig.from_env(
        {"AI_RETRIEVAL_TOP_K": "0", "AI_SEMANTIC_MIN_SCORE": "2.5"}
    )
    assert config.top_k == 1
    assert config.min_semantic_score == 1.0


def test_default_curated_corpus_retrieves_relevant_sources_with_lexical_embedding(
    db, caplog
):
    embedder = build_embedding_service(EmbeddingConfig(backend="lexical"))
    indexed = reindex_knowledge_base(
        db, embedder, include_curated=True, include_reports=False
    )
    assert indexed.curated_documents == 7
    assert indexed.chunks_written >= 10

    secret_token = "supersecret-token-xyz"
    scan = _make_scan(
        db,
        input_type="message",
        raw_input=(
            "URGENT: Your SBI KYC is blocked. Verify now at "
            f"https://sbi-kyc-verify.xyz/login?token={secret_token} "
            "and share OTP 4321 immediately."
        ),
        findings=(
            (
                "SUSPICIOUS_TLD",
                15,
                "This link ends with a risky suffix.",
            ),
            (
                "ASKS_FOR_SECRET",
                50,
                "This message asks for an OTP or password.",
            ),
        ),
    )

    with caplog.at_level(logging.INFO, logger="scamshield.ai"):
        result = retrieve_knowledge_for_scan(db, scan, embedder)

    assert 3 <= len(result.chunks) <= 5
    assert result.evidence_basis == "scan_and_knowledge"
    assert result.diagnostics.reason == "selected"
    assert result.diagnostics.visible_chunks == indexed.chunks_written
    assert result.diagnostics.selected_chunks == len(result.chunks)
    assert result.diagnostics.selected_documents == len(
        {chunk.document_id for chunk in result.chunks}
    )
    assert result.diagnostics.selected_documents >= 2
    assert result.diagnostics.selected_scores == [
        chunk.score for chunk in result.chunks
    ]
    assert result.diagnostics.selected_scores == sorted(
        result.diagnostics.selected_scores, reverse=True
    )
    assert result.diagnostics.top_score == max(
        result.diagnostics.selected_scores
    )

    source_ids = {ref.source_id for ref in result.references}
    assert "curated-fake-kyc-bank" in source_ids
    assert all(ref.source_type == CURATED_DOCUMENT for ref in result.references)
    assert all(ref.publisher == "ScamShield" for ref in result.references)
    assert all(ref.published_at == "2026-12-18" for ref in result.references)
    assert all(ref.approval_status == "approved" for ref in result.references)
    assert all(
        ref.source_url is not None and ref.source_url.startswith("https://")
        for ref in result.references
    )
    assert len({ref.reference_id for ref in result.references}) == len(
        result.references
    )
    assert all(
        "?" not in (ref.source_url or "") for ref in result.references
    )
    assert secret_token not in repr(result)
    assert "4321" not in repr(result)
    assert len({chunk.reference_id for chunk in result.chunks}) >= 2

    log_text = caplog.text
    assert '"selected_documents":' in log_text
    assert '"selected_scores":' in log_text
    assert secret_token not in log_text
    assert "sbi-kyc-verify.xyz" not in log_text


def test_default_curated_corpus_returns_no_sources_for_irrelevant_scan(db):
    embedder = build_embedding_service(EmbeddingConfig(backend="lexical"))
    indexed = reindex_knowledge_base(
        db, embedder, include_curated=True, include_reports=False
    )
    scan = _make_scan(
        db,
        input_type="message",
        raw_input="Hello, shall we meet for coffee tomorrow afternoon?",
        findings=(),
    )

    result = retrieve_knowledge_for_scan(db, scan, embedder)

    assert indexed.chunks_written > 0
    assert result.diagnostics.visible_chunks == indexed.chunks_written
    assert result.chunks == []
    assert result.references == []
    assert result.indicators == []
    assert result.campaigns == []
    assert result.evidence_basis == "none"
    assert result.diagnostics.reason == "no_relevant_chunks"
    assert result.diagnostics.selected_documents == 0
    assert result.diagnostics.selected_scores == []
    assert result.diagnostics.top_score == 0.0


def test_empty_knowledge_base_reports_no_visible_chunks(db):
    scan = _make_scan(
        db,
        raw_input="https://evil.xyz/login",
        findings=(("SUSPICIOUS_TLD", 15, "Risky suffix."),),
    )

    result = retrieve_knowledge_for_scan(db, scan, None)

    assert result.diagnostics.visible_chunks == 0
    assert result.diagnostics.knowledge_available is False
    assert result.diagnostics.reason == "no_visible_chunks"
    assert result.diagnostics.selected_documents == 0
    assert result.diagnostics.selected_scores == []
    assert result.chunks == []
    assert result.references == []
    assert result.evidence_basis == "scan_only"
