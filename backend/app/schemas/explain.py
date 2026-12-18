"""Response schema for AI-assisted scan explanations."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

SourceReferenceType = Literal[
    "community_indicator",
    "campaign",
    "curated_document",
    "approved_report",
]
EvidenceBasis = Literal[
    "scan_and_knowledge",
    "knowledge_only",
    "scan_only",
    "none",
]
ConfidenceLevel = Literal["low", "medium", "high"]
VerifiedPatternType = Literal["campaign", "community_indicator"]


class SourceReferenceOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reference_id: str = Field(min_length=1, max_length=16)
    source_type: SourceReferenceType
    source_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=300)
    detail: str = Field(min_length=1, max_length=300)
    source_url: str | None = Field(default=None, max_length=500)
    publisher: str | None = Field(default=None, max_length=200)
    published_at: str | None = Field(default=None, max_length=32)
    document_type: str | None = Field(default=None, max_length=64)
    scam_categories: list[str] = Field(default_factory=list, max_length=20)
    language: str | None = Field(default=None, max_length=16)
    approval_status: str | None = Field(default=None, max_length=32)
    reference_title: str | None = Field(default=None, max_length=300)
    license: str | None = Field(default=None, max_length=200)


class EvidenceCardOut(SourceReferenceOut):
    """Reference metadata shown as an evidence card, with a safe excerpt."""

    excerpt: str | None = Field(default=None, max_length=500)


class TechnicalIndicatorOut(BaseModel):
    """One deterministic warning sign actually emitted by the scan rules."""

    model_config = ConfigDict(extra="forbid")

    rule_code: str = Field(min_length=1, max_length=64)
    severity: int = Field(ge=0, le=100)
    explanation: str = Field(min_length=1, max_length=500)


class VerifiedPatternOut(BaseModel):
    """A verified community indicator or campaign matched during retrieval."""

    model_config = ConfigDict(extra="forbid")

    reference_id: str = Field(min_length=1, max_length=16)
    pattern_type: VerifiedPatternType
    title: str = Field(min_length=1, max_length=300)
    detail: str = Field(min_length=1, max_length=500)
    scam_type: str | None = Field(default=None, max_length=64)
    report_count: int | None = Field(default=None, ge=0)


class EvidenceConfidenceOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: ConfidenceLevel
    score: int = Field(ge=0, le=100)
    basis: EvidenceBasis
    signals: list[str] = Field(default_factory=list, max_length=10)
    limitations: list[str] = Field(default_factory=list, max_length=10)


class RetrievalSummaryOut(BaseModel):
    """PII-free diagnostics describing what retrieval actually observed."""

    model_config = ConfigDict(extra="forbid")

    basis: EvidenceBasis
    mode: str = Field(default="unavailable", max_length=64)
    reason: str = Field(default="not_started", max_length=64)
    visible_chunks: int = Field(default=0, ge=0)
    candidate_chunks: int = Field(default=0, ge=0)
    selected_chunks: int = Field(default=0, ge=0)
    selected_documents: int = Field(default=0, ge=0)
    selected_scores: list[float] = Field(default_factory=list, max_length=10)
    source_count: int = Field(default=0, ge=0)
    exact_indicator_matches: int = Field(default=0, ge=0)
    campaign_matches: int = Field(default=0, ge=0)
    top_score: float = Field(default=0.0, ge=0.0, le=1.0)
    embedder_model: str | None = Field(default=None, max_length=200)
    embedding_error: str | None = Field(default=None, max_length=120)
    retrieval_error: str | None = Field(default=None, max_length=120)


class ScanExplanationOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    risk_score: int
    verdict: str
    language: str = Field(default="en", min_length=2, max_length=16)
    executive_summary: str = Field(min_length=1, max_length=1500)
    simple_explanation: str = Field(min_length=1, max_length=1500)
    why_findings_matter: list[str] = Field(min_length=1, max_length=15)
    potential_risks: list[str] = Field(default_factory=list, max_length=10)
    similar_scam_patterns: list[str] = Field(default_factory=list, max_length=10)
    recommended_actions: list[str] = Field(min_length=1, max_length=15)
    technical_indicators: list[TechnicalIndicatorOut] = Field(
        default_factory=list, max_length=60
    )
    evidence: list[EvidenceCardOut] = Field(
        default_factory=list, max_length=30
    )
    verified_similar_patterns: list[VerifiedPatternOut] = Field(
        default_factory=list, max_length=10
    )
    evidence_confidence: EvidenceConfidenceOut
    retrieval_summary: RetrievalSummaryOut
    source_references: list[SourceReferenceOut] = Field(
        default_factory=list, max_length=30
    )
    uncertainty_statement: str | None = Field(default=None, max_length=600)
