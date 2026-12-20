"""AI-assisted explanation endpoint for stored scans.

The endpoint is read-only for scan data: it never recalculates or changes the
stored risk score, verdict or findings. AI is explicitly opt-in, rate-limited,
and degrades to a generic 503 on retrieval/provider/model failures without
affecting normal scanning endpoints.

Everything deterministic in the response (technical indicators, evidence cards,
verified patterns, confidence, retrieval summary and source metadata) is built
by the backend from the stored scan and real retrieval results. The model can
only contribute prose.
"""

from __future__ import annotations

import hashlib
import logging
import threading
import uuid as uuid_module
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from app.ai_services.embeddings import (
    EmbeddingConfig,
    EmbeddingService,
    build_embedding_service,
)
from app.ai_services.explanation import (
    DEFAULT_LANGUAGE,
    INSUFFICIENT_EVIDENCE_STATEMENT,
    SCAN_ONLY_STATEMENT,
    SUPPORTED_LANGUAGES,
    build_explanation_prompts,
    parse_explanation_response,
    sanitize_explanation_draft,
)
from app.ai_services.llm import (
    LLMProvider,
    GroqProvider,
    LLMError,
    LLMRateLimitError,
    ai_explanations_enabled,
)
from app.ai_services.retrieval import (
    RetrievalConfig,
    RetrievalResult,
    retrieve_knowledge_for_scan,
)
from app.ai_services.sanitize import sanitize_ai_text
from app.api.deps import get_current_user_optional
from app.core.client_ip import client_ip
from app.core.database import get_db
from app.core.rate_limit import build_limiter
from app.models.db_models import Scan, User
from app.schemas.explain import (
    EvidenceCardOut,
    EvidenceConfidenceOut,
    RetrievalSummaryOut,
    ScanExplanationOut,
    SourceReferenceOut,
    TechnicalIndicatorOut,
    VerifiedPatternOut,
)
from app.services.api_throttle import rate_limit_headers

router = APIRouter()
ai_logger = logging.getLogger("scamshield.ai")

AI_DISABLED_MSG = "AI explanations are not enabled."
AI_UNAVAILABLE_MSG = (
    "AI explanation is unavailable right now. Please try again later."
)
AI_RATE_LIMIT_MSG = "Too many AI explanation requests. Try again later."
AI_PROVIDER_RATE_LIMIT_MSG = (
    "The AI service is busy right now. Please try again later."
)
AI_LANGUAGE_MSG = "Unsupported explanation language."

# 20 AI explanations per hour per logged-in user (or hashed anonymous IP).
# Redis-backed when REDIS_URL is set, in-memory otherwise, matching other
# limiters in the app.
AI_EXPLAIN_PER_HOUR = 20
explain_limiter = build_limiter(
    AI_EXPLAIN_PER_HOUR, 60 * 60, scope="ai-explain"
)

_CAMPAIGN_DETAILS = {
    "exact_indicator": "An exact community indicator belongs to this campaign.",
    "approved_report": "An approved community report belongs to this campaign.",
    "similar_scam_type": (
        "The scan matched the same scam type as this reported campaign."
    ),
}

_SAFE_LIMITATION = (
    "A scan checks warning signs and cannot prove that a link, message or "
    "payment request is safe."
)


_embedder_lock = threading.Lock()
_embedder_cache: tuple[EmbeddingConfig, EmbeddingService | Any] | None = None


def get_explanation_embedder() -> Any | None:
    """Provide one lazily loaded embedding service per configuration.

    ``build_embedding_service`` uses sentence-transformers when installed and
    otherwise the deterministic offline hashing embedder, so retrieval still
    works on a fresh machine with no model download.
    """
    global _embedder_cache
    try:
        config = EmbeddingConfig.from_env()
        with _embedder_lock:
            if _embedder_cache is not None and _embedder_cache[0] == config:
                return _embedder_cache[1]
            service = build_embedding_service(config)
            _embedder_cache = (config, service)
            return service
    except Exception as exc:
        ai_logger.warning(
            "AI embedding service unavailable (error_type=%s)",
            type(exc).__name__,
        )
        return None


def get_llm_provider() -> LLMProvider | None:
    """Provide the configured GroqCloud provider; tests override it."""
    try:
        return GroqProvider.from_env()
    except ValueError as exc:
        ai_logger.warning("Groq provider configuration failed: %s", exc)
        return None
    except Exception as exc:
        ai_logger.warning(
            "Groq provider initialization failed (error_type=%s)",
            type(exc).__name__,
        )
        return None


def _get_accessible_scan(
    db: Session, scan_id: str, current_user: User | None
) -> Scan:
    try:
        uuid_module.UUID(scan_id)
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(status_code=404, detail="Scan not found")
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.user_id is not None:
        allowed = current_user is not None and (
            current_user.id == scan.user_id or current_user.role == "admin"
        )
        if not allowed:
            # Same generic 404 as GET /api/scan/{id}, so ids cannot be probed.
            raise HTTPException(status_code=404, detail="Scan not found")
    return scan


def _rate_key(user: User | None, ip: str) -> str:
    if user is not None:
        return f"user:{user.id}"
    digest = hashlib.sha256(ip.encode("utf-8")).hexdigest()
    return f"ip:{digest}"


def _ordered_findings(scan: Scan) -> list[Any]:
    rows = list(getattr(scan, "findings", None) or [])
    return sorted(rows, key=lambda f: (getattr(f, "id", None) or 0))


def _technical_indicators(scan: Scan) -> list[TechnicalIndicatorOut]:
    """Build indicators only from findings the rule engine actually emitted."""
    indicators: list[TechnicalIndicatorOut] = []
    for finding in _ordered_findings(scan)[:60]:
        code = (
            sanitize_ai_text(str(finding.rule_code or ""), max_chars=64)
            or "UNKNOWN_RULE"
        )
        explanation = (
            sanitize_ai_text(
                str(finding.explanation or ""), max_chars=500
            )
            or "This check found a warning sign."
        )
        try:
            severity = max(0, min(100, int(finding.severity or 0)))
        except (TypeError, ValueError):
            severity = 0
        indicators.append(
            TechnicalIndicatorOut(
                rule_code=code,
                severity=severity,
                explanation=explanation,
            )
        )
    return indicators


def _source_reference_out(reference: Any) -> SourceReferenceOut:
    return SourceReferenceOut(
        reference_id=reference.reference_id,
        source_type=reference.source_type,
        source_id=reference.source_id,
        title=reference.title,
        detail=reference.detail,
        source_url=reference.source_url,
        publisher=reference.publisher,
        published_at=reference.published_at,
        document_type=reference.document_type,
        scam_categories=list(reference.scam_categories or []),
        language=reference.language,
        approval_status=reference.approval_status,
        reference_title=reference.reference_title,
        license=reference.license,
    )


def _evidence_cards(retrieval: RetrievalResult) -> list[EvidenceCardOut]:
    excerpts: dict[str, str] = {}
    for chunk in retrieval.chunks:
        if not chunk.reference_id or chunk.reference_id in excerpts:
            continue
        excerpt = sanitize_ai_text(chunk.content or "", max_chars=280).strip()
        if excerpt:
            excerpts[chunk.reference_id] = excerpt

    cards: list[EvidenceCardOut] = []
    for reference in retrieval.references[:30]:
        cards.append(
            EvidenceCardOut(
                reference_id=reference.reference_id,
                source_type=reference.source_type,
                source_id=reference.source_id,
                title=reference.title,
                detail=reference.detail,
                source_url=reference.source_url,
                publisher=reference.publisher,
                published_at=reference.published_at,
                document_type=reference.document_type,
                scam_categories=list(reference.scam_categories or []),
                language=reference.language,
                approval_status=reference.approval_status,
                reference_title=reference.reference_title,
                license=reference.license,
                excerpt=excerpts.get(reference.reference_id),
            )
        )
    return cards


def _verified_patterns(retrieval: RetrievalResult) -> list[VerifiedPatternOut]:
    patterns: list[VerifiedPatternOut] = []
    for indicator in retrieval.indicators:
        value = (
            sanitize_ai_text(indicator.display_value, max_chars=120)
            or "[masked]"
        )
        indicator_type = (
            sanitize_ai_text(indicator.indicator_type, max_chars=32)
            or "indicator"
        )
        patterns.append(
            VerifiedPatternOut(
                reference_id=indicator.reference_id,
                pattern_type="community_indicator",
                title=(
                    f"Community indicator ({indicator_type}): {value}"
                ),
                detail=(
                    "Exact match with an indicator reported by the community."
                ),
            )
        )
    for campaign in retrieval.campaigns:
        patterns.append(
            VerifiedPatternOut(
                reference_id=campaign.reference_id,
                pattern_type="campaign",
                title=campaign.title,
                detail=_CAMPAIGN_DETAILS.get(
                    campaign.match_reason,
                    "Related community scam campaign.",
                ),
                scam_type=campaign.scam_type,
                report_count=campaign.report_count,
            )
        )
    return patterns[:10]


def _evidence_confidence(
    scan: Scan, retrieval: RetrievalResult
) -> EvidenceConfidenceOut:
    findings_count = len(_ordered_findings(scan))
    knowledge_refs = [
        reference
        for reference in retrieval.references
        if reference.source_type in ("curated_document", "approved_report")
    ]

    score = 0
    signals: list[str] = []
    if findings_count:
        score += 20
        signals.append("The scan emitted one or more rule-based warning signs.")
    if retrieval.indicators:
        score += 30
        signals.append("An exact community indicator matched this scan.")
    if retrieval.campaigns:
        score += 20
        signals.append("A reported community campaign matched this scan.")
    if knowledge_refs:
        score += 30
        signals.append(
            "Verified guidance or an approved community report was retrieved."
        )
    score = max(0, min(100, score))
    level = "high" if score >= 70 else "medium" if score >= 35 else "low"

    limitations: list[str] = []
    if findings_count == 0:
        limitations.append(
            "No rule-based warning signs were found by the checks that ran."
        )
    if retrieval.evidence_basis == "scan_only":
        limitations.append(
            "No matching fraud guidance or verified community reports were "
            "retrieved, so this explanation uses scan warning signs only."
        )
    if retrieval.evidence_basis == "none":
        limitations.append(
            "No verified sources or scan warning signs were available."
        )
    if retrieval.diagnostics.retrieval_error is not None:
        limitations.append(
            "Some knowledge retrieval checks could not run, so the evidence "
            "may be incomplete."
        )
    if retrieval.diagnostics.model_mismatch_chunks > 0:
        limitations.append(
            "Stored knowledge embeddings use a different model, so semantic "
            "matching was skipped until the knowledge base is reindexed."
        )
    if not retrieval.references:
        limitations.append(
            "No retrieved sources were used, so a specific scam pattern "
            "cannot be confirmed."
        )
    limitations.append(_SAFE_LIMITATION)

    return EvidenceConfidenceOut(
        level=level,
        score=score,
        basis=retrieval.evidence_basis,
        signals=signals[:10],
        limitations=limitations[:10],
    )


def _retrieval_summary(retrieval: RetrievalResult) -> RetrievalSummaryOut:
    diagnostics = retrieval.diagnostics
    return RetrievalSummaryOut(
        basis=retrieval.evidence_basis,
        mode=diagnostics.retrieval_mode,
        reason=diagnostics.reason,
        visible_chunks=diagnostics.visible_chunks,
        candidate_chunks=diagnostics.candidate_chunks,
        selected_chunks=diagnostics.selected_chunks,
        selected_documents=diagnostics.selected_documents,
        selected_scores=[
            max(0.0, min(1.0, float(score)))
            for score in diagnostics.selected_scores[:10]
        ],
        source_count=len(retrieval.references),
        exact_indicator_matches=diagnostics.exact_indicator_matches,
        campaign_matches=len(retrieval.campaigns),
        top_score=max(0.0, min(1.0, float(diagnostics.top_score or 0.0))),
        embedder_model=diagnostics.embedder_model,
        embedding_error=diagnostics.embedding_error,
        retrieval_error=diagnostics.retrieval_error,
    )


@router.post(
    "/api/scan/{scan_id}/explain",
    response_model=ScanExplanationOut,
)
def explain_scan(
    scan_id: str,
    request: Request,
    response: Response,
    language: str = Query(default=DEFAULT_LANGUAGE, max_length=16),
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_current_user_optional),
    embedder: Any | None = Depends(get_explanation_embedder),
    llm_provider: LLMProvider | None = Depends(get_llm_provider),
):
    scan = _get_accessible_scan(db, scan_id, current_user)

    if not ai_explanations_enabled():
        ai_logger.info(
            "AI explanation disabled: set AI_EXPLAIN_ENABLED=true and "
            "configure GROQ_API_KEY in the backend environment"
        )
        raise HTTPException(status_code=503, detail=AI_DISABLED_MSG)
    if llm_provider is None:
        raise HTTPException(status_code=503, detail=AI_UNAVAILABLE_MSG)

    requested_language = (language or "").strip().lower() or DEFAULT_LANGUAGE
    if requested_language not in SUPPORTED_LANGUAGES:
        raise HTTPException(status_code=422, detail=AI_LANGUAGE_MSG)

    key = _rate_key(current_user, client_ip(request))
    blocked, retry_after = explain_limiter.is_blocked(key)
    if blocked:
        raise HTTPException(
            status_code=429,
            detail=AI_RATE_LIMIT_MSG,
            headers={"Retry-After": str(retry_after)},
        )
    explain_limiter.record_hit(key)
    remaining = explain_limiter.remaining(key)
    for header, value in rate_limit_headers(
        explain_limiter.max_attempts, remaining
    ).items():
        response.headers[header] = value

    findings_count = len(_ordered_findings(scan))
    config = RetrievalConfig.from_env()
    try:
        retrieval = retrieve_knowledge_for_scan(
            db,
            scan,
            embedder,
            config=config,
        )
    except Exception as exc:
        ai_logger.warning(
            "AI evidence retrieval failed; continuing without retrieved "
            "evidence (error_type=%s)",
            type(exc).__name__,
        )
        retrieval = RetrievalResult.empty(
            reason="retrieval_failed",
            scan_findings_count=findings_count,
            retrieval_error=type(exc).__name__,
        )

    system_prompt, user_prompt = build_explanation_prompts(
        scan, retrieval, language=requested_language
    )
    try:
        raw_response = llm_provider.generate(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
        )
        draft = parse_explanation_response(raw_response)
        draft = sanitize_explanation_draft(draft)
    except LLMRateLimitError as exc:
        ai_logger.warning(
            "GroqCloud API rate limit (retry_after=%s, provider_code=%s)",
            exc.retry_after,
            exc.provider_code,
        )
        headers = (
            {"Retry-After": str(exc.retry_after)}
            if exc.retry_after is not None
            else {}
        )
        raise HTTPException(
            status_code=429,
            detail=AI_PROVIDER_RATE_LIMIT_MSG,
            headers=headers,
        ) from None
    except Exception as exc:
        # Provider, timeout and validation failures get a generic reply. Raw
        # prompts/output/exceptions are never echoed or logged.
        if isinstance(exc, LLMError):
            ai_logger.warning(
                "AI explanation generation failed (error=%s, http_status=%s, "
                "provider_code=%s)",
                str(exc),
                exc.status_code,
                exc.provider_code,
            )
        else:
            ai_logger.warning(
                "AI explanation generation failed (error_type=%s)",
                type(exc).__name__,
            )
        raise HTTPException(status_code=503, detail=AI_UNAVAILABLE_MSG) from None

    if findings_count == 0:
        uncertainty = INSUFFICIENT_EVIDENCE_STATEMENT
    elif not retrieval.references:
        uncertainty = SCAN_ONLY_STATEMENT
    else:
        uncertainty = draft.uncertainty_statement

    return ScanExplanationOut(
        scan_id=scan.id,
        risk_score=scan.risk_score,
        verdict=scan.verdict,
        language=requested_language,
        executive_summary=draft.executive_summary or draft.simple_explanation,
        simple_explanation=draft.simple_explanation,
        why_findings_matter=draft.why_findings_matter,
        potential_risks=draft.potential_risks,
        similar_scam_patterns=draft.similar_scam_patterns,
        recommended_actions=draft.recommended_actions,
        technical_indicators=_technical_indicators(scan),
        evidence=_evidence_cards(retrieval),
        verified_similar_patterns=_verified_patterns(retrieval),
        evidence_confidence=_evidence_confidence(scan, retrieval),
        retrieval_summary=_retrieval_summary(retrieval),
        source_references=[
            _source_reference_out(reference)
            for reference in retrieval.references
        ],
        uncertainty_statement=uncertainty,
    )
