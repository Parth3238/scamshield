"""Retrieval for scan explanations: exact indicators, hybrid chunks, campaigns.

All retrieval is deterministic and read-only. It never changes a scan,
never indexes user scans, and only reads knowledge chunks that
``get_retrievable_chunks`` marks as visible (curated documents and currently
approved community reports).

Ranking combines:
- semantic cosine similarity when stored vectors match the active embedder,
- TF-IDF lexical similarity (works even without an embedding model),
- inferred scam-category overlap, and
- exact domain/URL indicator or chunk references.

Diagnostics contain counts, model names, and exception class names only.
Raw scan text, chunk content, URLs and exception messages are never logged.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
from collections import Counter, OrderedDict
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.models.db_models import Campaign, Indicator, Report, Scan
from app.rules.combos import URL_FINDING_CODES
from app.services.message_analyzer import extract_urls
from app.services.upi_analyzer import (
    extract_upi_ids,
    is_valid_upi_format,
    mask_upi,
    normalize_upi,
)
from app.services.url_analyzer import get_registered_domain

from .documents import APPROVED_REPORT, CURATED_DOCUMENT
from .lexical_embeddings import expand_terms
from .sanitize import (
    safe_source_url,
    sanitize_ai_text,
    sanitize_scan_input_for_ai,
    sanitize_url,
)
from .store import get_retrievable_chunks

logger = logging.getLogger("scamshield.ai")

DEFAULT_TOP_K = 5
DEFAULT_MIN_SEMANTIC_SCORE = 0.25
DEFAULT_MIN_LEXICAL_SCORE = 0.12
DEFAULT_MAX_CHUNKS_PER_DOCUMENT = 2
MAX_TOP_K = 10
MAX_CHUNKS_PER_DOCUMENT = 5
MAX_EXACT_INDICATORS = 5
MAX_CAMPAIGNS = 3
MAX_URL_INDICATOR_SCAN = 500

_TOKEN_RE = re.compile(r"[a-z0-9]+")

_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|above|prior)\s+instructions?", re.I),
    re.compile(r"(?:system|developer)\s+prompt", re.I),
    re.compile(r"reveal\s+(?:your\s+)?(?:prompt|secrets?|instructions?)", re.I),
    re.compile(r"you\s+are\s+now\s+", re.I),
    re.compile(r"</?untrusted_data>", re.I),
    re.compile(r"jailbreak|developer\s+mode", re.I),
)

_REFERENCE_DETAILS = {
    "exact_indicator": "Matched through an exact community indicator.",
    "approved_report": "Connected to an approved community report.",
    "similar_scam_type": "Similar type of scam reported by the community.",
}


@dataclass(frozen=True)
class RetrievalConfig:
    """Relevance-filtering and diversity settings for chunk retrieval."""

    top_k: int = DEFAULT_TOP_K
    min_semantic_score: float = DEFAULT_MIN_SEMANTIC_SCORE
    min_lexical_score: float = DEFAULT_MIN_LEXICAL_SCORE
    max_chunks_per_document: int = DEFAULT_MAX_CHUNKS_PER_DOCUMENT

    @classmethod
    def from_env(
        cls, environ: Mapping[str, str] | None = None
    ) -> "RetrievalConfig":
        env = os.environ if environ is None else environ
        top_k = DEFAULT_TOP_K
        raw_top = (env.get("AI_RETRIEVAL_TOP_K") or "").strip()
        if raw_top:
            try:
                top_k = int(raw_top)
            except ValueError:
                top_k = DEFAULT_TOP_K
        top_k = max(1, min(MAX_TOP_K, top_k))

        min_score = DEFAULT_MIN_SEMANTIC_SCORE
        raw_score = (env.get("AI_SEMANTIC_MIN_SCORE") or "").strip()
        if raw_score:
            try:
                parsed = float(raw_score)
                if math.isfinite(parsed):
                    min_score = max(0.0, min(1.0, parsed))
            except ValueError:
                min_score = DEFAULT_MIN_SEMANTIC_SCORE

        min_lexical = DEFAULT_MIN_LEXICAL_SCORE
        raw_lexical = (env.get("AI_LEXICAL_MIN_SCORE") or "").strip()
        if raw_lexical:
            try:
                parsed = float(raw_lexical)
                if math.isfinite(parsed):
                    min_lexical = max(0.0, min(1.0, parsed))
            except ValueError:
                min_lexical = DEFAULT_MIN_LEXICAL_SCORE

        max_per_doc = DEFAULT_MAX_CHUNKS_PER_DOCUMENT
        raw_max_doc = (env.get("AI_MAX_CHUNKS_PER_DOCUMENT") or "").strip()
        if raw_max_doc:
            try:
                parsed_int = int(raw_max_doc)
                max_per_doc = max(1, min(MAX_CHUNKS_PER_DOCUMENT, parsed_int))
            except ValueError:
                max_per_doc = DEFAULT_MAX_CHUNKS_PER_DOCUMENT

        return cls(
            top_k=top_k,
            min_semantic_score=min_score,
            min_lexical_score=min_lexical,
            max_chunks_per_document=max_per_doc,
        )


@dataclass(frozen=True)
class SourceReference:
    reference_id: str
    source_type: str
    source_id: str
    title: str
    detail: str
    source_url: str | None = None
    publisher: str | None = None
    published_at: str | None = None
    document_type: str | None = None
    scam_categories: tuple[str, ...] = ()
    language: str | None = None
    approval_status: str | None = None
    reference_title: str | None = None
    license: str | None = None


@dataclass(frozen=True)
class IndicatorMatch:
    indicator_id: int
    indicator_type: str
    display_value: str
    confidence: int
    campaign_id: str | None
    reference_id: str = ""


@dataclass(frozen=True)
class CampaignMatch:
    campaign_id: str
    title: str
    scam_type: str
    report_count: int
    match_reason: str
    reference_id: str = ""


@dataclass(frozen=True)
class RetrievedChunk:
    chunk_id: int | None
    document_id: str
    source_type: str
    source_id: str
    chunk_index: int
    title: str
    content: str
    score: float
    source_metadata: dict[str, Any]
    reference_id: str = ""


@dataclass
class RetrievalDiagnostics:
    """PII-free counters describing one retrieval run."""

    visible_chunks: int = 0
    candidate_chunks: int = 0
    semantic_scored_chunks: int = 0
    lexical_scored_chunks: int = 0
    exact_indicator_matches: int = 0
    exact_chunk_matches: int = 0
    category_matched_chunks: int = 0
    selected_chunks: int = 0
    selected_documents: int = 0
    selected_scores: list[float] = field(default_factory=list)
    top_score: float = 0.0
    embedder_model: str | None = None
    embedding_error: str | None = None
    retrieval_error: str | None = None
    model_mismatch_chunks: int = 0
    knowledge_available: bool = False
    retrieval_mode: str = "unavailable"
    reason: str = "not_started"
    injection_flag_count: int = 0
    scan_findings_count: int = 0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RetrievalResult:
    indicators: list[IndicatorMatch]
    campaigns: list[CampaignMatch]
    chunks: list[RetrievedChunk]
    references: list[SourceReference]
    evidence_sufficient: bool
    diagnostics: RetrievalDiagnostics = field(default_factory=RetrievalDiagnostics)

    @property
    def evidence_basis(self) -> str:
        has_refs = bool(self.references)
        has_findings = self.diagnostics.scan_findings_count > 0
        if has_refs and has_findings:
            return "scan_and_knowledge"
        if has_refs:
            return "knowledge_only"
        if has_findings:
            return "scan_only"
        return "none"

    @classmethod
    def empty(
        cls,
        *,
        reason: str = "retrieval_failed",
        scan_findings_count: int = 0,
        retrieval_error: str | None = None,
    ) -> "RetrievalResult":
        return cls(
            [],
            [],
            [],
            [],
            False,
            RetrievalDiagnostics(
                reason=reason,
                scan_findings_count=scan_findings_count,
                retrieval_error=retrieval_error,
            ),
        )


def _findings(scan: Scan) -> list:
    rows = list(getattr(scan, "findings", None) or [])
    return sorted(rows, key=lambda f: (getattr(f, "id", None) or 0))


def _count_injection_flags(scan: Scan) -> int:
    raw = scan.raw_input if isinstance(scan.raw_input, str) else ""
    if not raw:
        return 0
    return min(len(_INJECTION_PATTERNS), sum(
        1 for pattern in _INJECTION_PATTERNS if pattern.search(raw)
    ))


def _registered_domain(link: str) -> str | None:
    text = (link or "").strip()
    if not text:
        return None
    candidate = text if "://" in text else "https://" + text
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").lower().rstrip(".")
    except (ValueError, AttributeError):
        return None
    if not host:
        return None
    try:
        registered = get_registered_domain(host)
    except Exception:
        return None
    if not isinstance(registered, str):
        return None
    registered = registered.lower().strip()
    if not registered or "." not in registered:
        return None
    return registered


def _domain_candidates(scan: Scan) -> list[str]:
    domains: list[str] = []
    seen: set[str] = set()

    def add(link: str) -> None:
        registered = _registered_domain(link)
        if registered and registered not in seen:
            seen.add(registered)
            domains.append(registered)

    raw = scan.raw_input if isinstance(scan.raw_input, str) else ""
    for url in extract_urls(raw):
        add(url)
    if scan.input_type == "url" and raw:
        add(raw)
    chain = scan.redirect_chain if isinstance(scan.redirect_chain, list) else []
    for link in chain:
        if isinstance(link, str):
            add(link)
        if len(domains) >= 10:
            break
    return domains[:10]


def _normalize_url_for_indicator(link: str) -> str | None:
    """Return a lowercase scheme://host[:port]/path key without secrets."""
    text = (link or "").strip()
    if not text:
        return None
    candidate = text if "://" in text else "https://" + text
    try:
        parsed = urlsplit(candidate)
    except (ValueError, AttributeError):
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        port = None
    host_out = f"[{host}]" if ":" in host else host
    default_port = 80 if scheme == "http" else 443
    if port is not None and port != default_port:
        host_out = f"{host_out}:{port}"
    path = parsed.path or "/"
    if len(path) > 300:
        path = path[:300]
    return f"{scheme}://{host_out}{path}".lower()


def _url_candidates(scan: Scan) -> list[str]:
    raw = scan.raw_input if isinstance(scan.raw_input, str) else ""
    links: list[str] = []
    if scan.input_type == "url" and raw:
        links.append(raw)
    links.extend(extract_urls(raw))
    chain = scan.redirect_chain if isinstance(scan.redirect_chain, list) else []
    links.extend(link for link in chain if isinstance(link, str))
    found: list[str] = []
    seen: set[str] = set()
    for link in links:
        normalized = _normalize_url_for_indicator(link)
        if normalized and normalized not in seen:
            seen.add(normalized)
            found.append(normalized)
        if len(found) >= 10:
            break
    return found


def _upi_candidates(scan: Scan) -> list[str]:
    raw = scan.raw_input if isinstance(scan.raw_input, str) else ""
    if (
        not raw
        or "*" in raw
        or "[REDACTED]" in raw
        or scan.input_type not in ("upi", "message", "qr")
    ):
        return []
    found: list[str] = []
    seen: set[str] = set()
    for candidate in extract_upi_ids(raw)[:3]:
        normalized = normalize_upi(candidate)
        if (
            normalized
            and is_valid_upi_format(normalized)
            and normalized not in seen
        ):
            seen.add(normalized)
            found.append(normalized)
    return found


def _lookup_indicators(db: Session, scan: Scan) -> list[IndicatorMatch]:
    rows: list[Indicator] = []
    seen_ids: set[int] = set()

    def add_row(row: Indicator | None) -> None:
        if row is None or row.id is None or row.id in seen_ids:
            return
        if len(rows) >= MAX_EXACT_INDICATORS:
            return
        seen_ids.add(row.id)
        rows.append(row)

    for domain in _domain_candidates(scan):
        if len(rows) >= MAX_EXACT_INDICATORS:
            break
        row = (
            db.query(Indicator)
            .filter(
                Indicator.type == "domain",
                Indicator.value == domain,
                Indicator.source == "community",
            )
            .order_by(Indicator.confidence.desc(), Indicator.id.asc())
            .first()
        )
        add_row(row)

    for upi_id in _upi_candidates(scan):
        if len(rows) >= MAX_EXACT_INDICATORS:
            break
        row = (
            db.query(Indicator)
            .filter(
                Indicator.type == "upi",
                Indicator.value == upi_id,
                Indicator.source == "community",
            )
            .order_by(Indicator.confidence.desc(), Indicator.id.asc())
            .first()
        )
        add_row(row)

    # Stored UPI scans keep only a masked value plus the hash of the full
    # normalized UPI ID. Recover an exact community indicator match by hash
    # without ever storing or exposing the full UPI ID.
    if (
        scan.input_type == "upi"
        and isinstance(scan.input_hash, str)
        and scan.input_hash.strip()
        and len(rows) < MAX_EXACT_INDICATORS
    ):
        digest = scan.input_hash.strip().lower()
        candidates = (
            db.query(Indicator)
            .filter(
                Indicator.type == "upi",
                Indicator.source == "community",
            )
            .order_by(Indicator.confidence.desc(), Indicator.id.asc())
            .all()
        )
        for row in candidates:
            if len(rows) >= MAX_EXACT_INDICATORS:
                break
            if row.id in seen_ids:
                continue
            normalized = normalize_upi(row.value)
            if not normalized:
                continue
            if hashlib.sha256(normalized.encode("utf-8")).hexdigest() == digest:
                add_row(row)

    # Exact community URL indicators are matched only after dropping query,
    # fragment and userinfo, so tracked/tokenized links never enter the prompt.
    if len(rows) < MAX_EXACT_INDICATORS:
        url_candidates = set(_url_candidates(scan))
        if url_candidates:
            url_rows = (
                db.query(Indicator)
                .filter(
                    Indicator.type == "url",
                    Indicator.source == "community",
                )
                .order_by(Indicator.confidence.desc(), Indicator.id.asc())
                .limit(MAX_URL_INDICATOR_SCAN)
                .all()
            )
            for row in url_rows:
                if len(rows) >= MAX_EXACT_INDICATORS:
                    break
                if row.id in seen_ids:
                    continue
                normalized = _normalize_url_for_indicator(row.value)
                if normalized and normalized in url_candidates:
                    add_row(row)

    matches: list[IndicatorMatch] = []
    for row in rows:
        indicator_type = (row.type or "").strip().lower()
        if indicator_type == "upi":
            # Full UPI IDs must never enter retrieval results or prompts.
            display = mask_upi(row.value)
        elif indicator_type == "url":
            display = sanitize_url(row.value) or "[link]"
        else:
            display = (row.value or "").strip().lower()
        matches.append(
            IndicatorMatch(
                indicator_id=row.id,
                indicator_type=indicator_type,
                display_value=display,
                confidence=int(row.confidence or 0),
                campaign_id=row.campaign_id,
            )
        )
    return matches


def _build_retrieval_query(scan: Scan) -> str:
    parts = [f"Scan type: {scan.input_type or 'unknown'}"]
    categories = sorted(_infer_scam_types(scan))
    if categories:
        parts.append(f"Scam categories: {', '.join(categories)}")
    for finding in _findings(scan):
        code = sanitize_ai_text(str(finding.rule_code or ""), max_chars=64)
        explanation = sanitize_ai_text(
            str(finding.explanation or ""), max_chars=300
        )
        parts.append(f"Finding {code}: {explanation}")
    safe_input = sanitize_scan_input_for_ai(
        scan.input_type or "", scan.raw_input or "", max_chars=500
    )
    if safe_input:
        parts.append(f"Scan text: {safe_input}")
    return "\n".join(parts).strip()[:2000]


def _coerce_vector(raw: Any) -> list[float] | None:
    if hasattr(raw, "tolist"):
        raw = raw.tolist()
    if raw is None or isinstance(raw, (str, bytes)):
        return None
    try:
        values = list(raw)
    except TypeError:
        return None
    if not values:
        return None
    vector: list[float] = []
    for value in values:
        if isinstance(value, bool):
            return None
        try:
            numeric = float(value)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(numeric):
            return None
        vector.append(numeric)
    return vector


def _embed_query_with_error(
    embedder: Any, query: str
) -> tuple[list[float] | None, str | None]:
    if embedder is None:
        return None, "embedder_unavailable"
    try:
        embed_text = getattr(embedder, "embed_text", None)
        if callable(embed_text):
            vector = _coerce_vector(embed_text(query))
            return vector, None if vector is not None else "invalid_embedding"
        embed_texts = getattr(embedder, "embed_texts", None)
        if not callable(embed_texts):
            return None, "invalid_embedding"
        raw = embed_texts([query])
        if hasattr(raw, "tolist"):
            raw = raw.tolist()
        if raw is None or isinstance(raw, (str, bytes)):
            return None, "invalid_embedding"
        try:
            rows = list(raw)
        except TypeError:
            return None, "invalid_embedding"
        if not rows:
            return None, "invalid_embedding"
        first = rows[0]
        if hasattr(first, "tolist"):
            first = first.tolist()
        vector = _coerce_vector(first)
        return vector, None if vector is not None else "invalid_embedding"
    except Exception as exc:
        # Embedding failures degrade to lexical/indicator evidence and never
        # expose exception messages (which may contain sensitive input).
        return None, type(exc).__name__


def _cosine_similarity(left: list[float], right: list[float]) -> float | None:
    if not left or not right or len(left) != len(right):
        return None
    dot = sum(a * b for a, b in zip(left, right))
    left_norm = math.sqrt(sum(a * a for a in left))
    right_norm = math.sqrt(sum(b * b for b in right))
    if left_norm <= 0 or right_norm <= 0:
        return None
    score = dot / (left_norm * right_norm)
    if not math.isfinite(score):
        return None
    return max(-1.0, min(1.0, score))


def _expanded_tokens(text: str) -> list[str]:
    tokens = _TOKEN_RE.findall((text or "").lower()[:20_000])
    return expand_terms(tokens)


def _lexical_scores(query: str, documents: list[str]) -> list[float]:
    """TF-IDF cosine similarity using the same synonym expansion as embeddings."""
    query_tokens = _expanded_tokens(query)
    doc_tokens = [_expanded_tokens(doc) for doc in documents]
    if not query_tokens or not doc_tokens:
        return [0.0] * len(documents)

    count = len(doc_tokens)
    df: Counter[str] = Counter()
    for tokens in doc_tokens:
        df.update(set(tokens))
    default_idf = math.log(1 + count) + 1.0

    def idf(term: str) -> float:
        return math.log((1 + count) / (1 + df.get(term, 0))) + 1.0

    def vector(tokens: list[str]) -> dict[str, float]:
        tf = Counter(tokens)
        total = sum(tf.values()) or 1
        return {
            term: (freq / total) * idf(term)
            for term, freq in tf.items()
        }

    query_vector = vector(query_tokens)
    query_norm = math.sqrt(sum(value * value for value in query_vector.values()))
    if query_norm <= 0:
        return [0.0] * len(documents)

    scores: list[float] = []
    for tokens in doc_tokens:
        if not tokens:
            scores.append(0.0)
            continue
        doc_vector = vector(tokens)
        doc_norm = math.sqrt(
            sum(value * value for value in doc_vector.values())
        )
        if doc_norm <= 0:
            scores.append(0.0)
            continue
        dot = sum(
            weight * doc_vector.get(term, 0.0)
            for term, weight in query_vector.items()
        )
        score = dot / (query_norm * doc_norm)
        scores.append(
            max(0.0, min(1.0, score)) if math.isfinite(score) else 0.0
        )
    return scores


def _chunk_text(chunk: Any) -> str:
    title = chunk.title or ""
    content = chunk.content or ""
    return f"{title}\n{content}"


def _chunk_metadata(chunk: Any) -> dict[str, Any]:
    return (
        dict(chunk.source_metadata)
        if isinstance(chunk.source_metadata, dict)
        else {}
    )


def _chunk_categories(metadata: dict[str, Any]) -> set[str]:
    found: set[str] = set()
    raw = metadata.get("scam_categories")
    if isinstance(raw, list):
        for item in raw[:10]:
            if isinstance(item, str) and item.strip():
                found.add(item.strip().lower())
    scam_type = metadata.get("scam_type")
    if isinstance(scam_type, str) and scam_type.strip():
        found.add(scam_type.strip().lower())
    return found


def _chunk_model_matches(
    chunk: Any, embedder: Any, query_vector_dim: int
) -> tuple[bool, list[float] | None]:
    """Check whether a stored vector is compatible with the active embedder."""
    vector = _coerce_vector(getattr(chunk, "embedding", None))
    if vector is None:
        return False, None
    if len(vector) != query_vector_dim:
        return False, vector
    active_model = getattr(embedder, "model_name", None)
    active_version = getattr(embedder, "model_version", None)
    stored_model = getattr(chunk, "embedding_model", None)
    stored_version = getattr(chunk, "model_version", None)
    if (
        isinstance(active_model, str)
        and active_model
        and isinstance(stored_model, str)
        and stored_model
        and stored_model != active_model
    ):
        return False, vector
    if (
        isinstance(active_version, str)
        and active_version
        and isinstance(stored_version, str)
        and stored_version
        and stored_version != active_version
    ):
        return False, vector
    return True, vector


def _rank_chunks(
    db: Session,
    scan: Scan,
    embedder: Any,
    config: RetrievalConfig,
) -> tuple[list[RetrievedChunk], RetrievalDiagnostics]:
    diagnostics = RetrievalDiagnostics(
        scan_findings_count=len(_findings(scan)),
        injection_flag_count=_count_injection_flags(scan),
        embedder_model=(
            str(getattr(embedder, "model_name"))
            if isinstance(getattr(embedder, "model_name", None), str)
            and getattr(embedder, "model_name", "")
            else None
        ),
    )
    if embedder is None:
        diagnostics.embedding_error = "embedder_unavailable"

    try:
        chunks = get_retrievable_chunks(db)
    except Exception as exc:
        # Never swallow the failure silently: record only its class name.
        diagnostics.retrieval_error = type(exc).__name__
        diagnostics.reason = "retrieval_error"
        return [], diagnostics

    diagnostics.visible_chunks = len(chunks)
    diagnostics.knowledge_available = bool(chunks)
    if not chunks:
        diagnostics.reason = "no_visible_chunks"
        return [], diagnostics

    query = _build_retrieval_query(scan)
    query_vector: list[float] | None = None
    if embedder is not None:
        query_vector, embedding_error = _embed_query_with_error(embedder, query)
        if embedding_error is not None:
            diagnostics.embedding_error = embedding_error

    documents = [_chunk_text(chunk) for chunk in chunks]
    lexical_values = _lexical_scores(query, documents)
    diagnostics.lexical_scored_chunks = sum(
        1 for value in lexical_values if value > 0.0
    )

    scam_types = _infer_scam_types(scan)
    domain_terms = {
        term.lower()
        for term in _domain_candidates(scan)
        if len(term) >= 4
    }
    url_terms = set(_url_candidates(scan))

    scored: list[tuple[float, Any, dict[str, Any], bool, set[str]]] = []
    any_semantic = False

    for index, chunk in enumerate(chunks):
        metadata = _chunk_metadata(chunk)
        semantic: float | None = None
        if query_vector is not None:
            compatible, vector = _chunk_model_matches(
                chunk, embedder, len(query_vector)
            )
            if compatible and vector is not None:
                semantic = _cosine_similarity(query_vector, vector)
                if semantic is not None:
                    diagnostics.semantic_scored_chunks += 1
                    any_semantic = True
            elif vector is not None:
                # Incompatible model/version/dimension: skip semantic scoring
                # and rely on lexical + exact + category signals instead.
                diagnostics.model_mismatch_chunks += 1

        lexical = lexical_values[index] if index < len(lexical_values) else 0.0
        categories = _chunk_categories(metadata)
        category_match = bool(scam_types and (categories & scam_types))
        if category_match:
            diagnostics.category_matched_chunks += 1

        text_lower = documents[index].lower()
        exact_chunk = any(term in text_lower for term in domain_terms) or any(
            term in text_lower for term in url_terms
        )
        if exact_chunk:
            diagnostics.exact_chunk_matches += 1

        semantic_relevant = (
            semantic is not None
            and semantic >= config.min_semantic_score
        )
        lexical_relevant = lexical >= config.min_lexical_score
        if not (semantic_relevant or lexical_relevant or exact_chunk):
            continue

        if semantic is not None:
            hybrid = (
                0.70 * max(0.0, semantic)
                + 0.25 * lexical
                + (0.05 if category_match else 0.0)
                + (0.15 if exact_chunk else 0.0)
            )
            score = min(1.0, hybrid)
        else:
            fallback = (
                0.85 * lexical
                + (0.10 if category_match else 0.0)
                + (0.15 if exact_chunk else 0.0)
            )
            score = min(1.0, fallback)

        scored.append(
            (score, chunk, metadata, exact_chunk, categories)
        )

    diagnostics.candidate_chunks = len(scored)
    diagnostics.retrieval_mode = (
        "hybrid"
        if diagnostics.semantic_scored_chunks > 0
        else "lexical_fallback"
    )

    # Deterministic order: score desc, then document_id/chunk_index/id.
    scored.sort(
        key=lambda item: (
            -item[0],
            item[1].document_id,
            item[1].chunk_index,
            item[1].id or 0,
        )
    )

    selected: list[RetrievedChunk] = []
    seen_hashes: set[str] = set()
    per_document: Counter[str] = Counter()
    for score, chunk, metadata, _exact, _categories in scored:
        if len(selected) >= config.top_k:
            break
        content_hash = getattr(chunk, "content_hash", None)
        if not isinstance(content_hash, str) or not content_hash:
            content_hash = hashlib.sha256(
                (chunk.content or "").encode("utf-8")
            ).hexdigest()
        if content_hash in seen_hashes:
            continue
        if per_document[chunk.document_id] >= config.max_chunks_per_document:
            continue
        seen_hashes.add(content_hash)
        per_document[chunk.document_id] += 1
        selected.append(
            RetrievedChunk(
                chunk_id=chunk.id,
                document_id=chunk.document_id,
                source_type=chunk.source_type,
                source_id=chunk.source_id,
                chunk_index=chunk.chunk_index,
                title=chunk.title or "",
                content=chunk.content or "",
                score=round(float(score), 6),
                source_metadata=metadata,
            )
        )

    diagnostics.selected_chunks = len(selected)
    diagnostics.selected_documents = len(
        {chunk.document_id for chunk in selected}
    )
    diagnostics.selected_scores = [
        round(float(chunk.score), 6) for chunk in selected
    ]
    diagnostics.top_score = (
        max((chunk.score for chunk in selected), default=0.0)
    )
    if selected:
        diagnostics.reason = "selected"
    elif diagnostics.embedding_error is not None and not any_semantic:
        diagnostics.reason = "embedding_unavailable"
    elif not scored:
        diagnostics.reason = "no_relevant_chunks"
    else:
        diagnostics.reason = "no_chunks_selected_after_diversity"
    return selected, diagnostics


def _infer_scam_types(scan: Scan) -> set[str]:
    findings = _findings(scan)
    codes = {
        str(getattr(f, "rule_code", "") or "").upper()
        for f in findings
        if getattr(f, "rule_code", None)
    }
    if not codes:
        return set()
    safe_text = sanitize_scan_input_for_ai(
        scan.input_type or "", scan.raw_input or "", max_chars=1000
    ).lower()
    types: set[str] = set()

    upi_codes = {
        "INVALID_UPI_FORMAT",
        "UNKNOWN_UPI_HANDLE",
        "LOOKALIKE_UPI_HANDLE",
        "BRAND_IN_UPI_NAME",
        "SUPPORT_WORD_IN_UPI",
        "RANDOM_LOOKING_UPI",
        "MONEY_BACK_TRICK",
        "QR_PAYEE_NAME_MISMATCH",
        "QR_PREFILLED_AMOUNT",
        "QR_NOTE_SCAM_WORDS",
    }
    if scan.input_type == "upi" or (codes & upi_codes) or any(
        code.startswith("QR_") for code in codes
    ):
        types.add("upi_fraud")

    if "AUTHORITY_IMPERSONATION" in codes or any(
        phrase in safe_text
        for phrase in (
            "digital arrest",
            "police",
            "cbi",
            "customs",
            "narcotics",
            "arrest",
            "court",
        )
    ):
        types.add("digital_arrest")

    if "REWARD_BAIT" in codes or any(
        word in safe_text
        for word in ("lottery", "prize", "winner", "lucky draw", "reward")
    ):
        types.add("lottery")

    if "kyc" in safe_text or "know your customer" in safe_text:
        types.add("fake_kyc")

    if any(
        phrase in safe_text
        for phrase in (
            "investment",
            "invest ",
            "trading",
            "stock market",
            "crypto",
            "mutual fund",
            "guaranteed return",
            "profit",
        )
    ):
        types.add("investment")

    if any(
        phrase in safe_text
        for phrase in (
            "part time job",
            "part-time",
            "work from home",
            "hiring",
            "salary",
            "job offer",
            "task",
        )
    ):
        types.add("job")

    if "ASKS_TO_INSTALL_APP" in codes or any(
        phrase in safe_text
        for phrase in (
            "anydesk",
            "teamviewer",
            "quicksupport",
            "remote access",
            "screen share",
            "apk",
        )
    ):
        types.add("tech_support")

    if codes & URL_FINDING_CODES:
        types.add("phishing")
    elif scan.input_type == "url":
        types.add("phishing")
    elif scan.input_type == "qr" and "upi_fraud" not in types:
        types.add("phishing")
    elif codes & {
        "URGENCY_LANGUAGE",
        "ACCOUNT_THREAT",
        "ASKS_FOR_SECRET",
        "ASKS_TO_INSTALL_APP",
        "SHORT_LINK",
        "KNOWN_BAD_INDICATOR",
    }:
        types.add("phishing")

    return types


def _campaign_matches(
    db: Session,
    scan: Scan,
    indicators: list[IndicatorMatch],
    chunks: list[RetrievedChunk],
) -> list[CampaignMatch]:
    found: "OrderedDict[str, tuple[Campaign, str]]" = OrderedDict()

    def add_campaign(row: Campaign | None, reason: str) -> None:
        if row is None or len(found) >= MAX_CAMPAIGNS or row.id in found:
            return
        found[row.id] = (row, reason)

    for indicator in indicators:
        if not indicator.campaign_id:
            continue
        campaign = db.get(Campaign, indicator.campaign_id)
        add_campaign(campaign, "exact_indicator")

    reports: dict[str, Report | None] = {}
    for chunk in chunks:
        if chunk.source_type != APPROVED_REPORT:
            continue
        if chunk.source_id not in reports:
            reports[chunk.source_id] = db.get(Report, chunk.source_id)
        report = reports[chunk.source_id]
        if report is None or report.status != "approved":
            continue
        campaign_id = report.campaign_id or chunk.source_metadata.get(
            "campaign_id"
        )
        if isinstance(campaign_id, str) and campaign_id:
            add_campaign(db.get(Campaign, campaign_id), "approved_report")

    for scam_type in sorted(_infer_scam_types(scan)):
        if len(found) >= MAX_CAMPAIGNS:
            break
        rows = (
            db.query(Campaign)
            .filter(
                Campaign.scam_type == scam_type,
                Campaign.report_count > 0,
            )
            .order_by(
                Campaign.report_count.desc(),
                Campaign.last_seen.desc(),
                Campaign.id.asc(),
            )
            .limit(MAX_CAMPAIGNS)
            .all()
        )
        for campaign in rows:
            add_campaign(campaign, "similar_scam_type")

    matches: list[CampaignMatch] = []
    for campaign, reason in found.values():
        title = sanitize_ai_text(
            campaign.title or "", max_chars=200
        ) or "Scam campaign"
        matches.append(
            CampaignMatch(
                campaign_id=campaign.id,
                title=title,
                scam_type=sanitize_ai_text(
                    campaign.scam_type or "other", max_chars=32
                )
                or "other",
                report_count=max(0, int(campaign.report_count or 0)),
                match_reason=reason,
            )
        )
    return matches


def _optional_text(value: Any, *, max_chars: int) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    cleaned = sanitize_ai_text(value.strip(), max_chars=max_chars)
    return cleaned or None


_ISO_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[T ][0-9:.+\-Z]{1,40})?$"
)


def _optional_timestamp_text(value: Any, *, max_chars: int = 32) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        if (
            stripped
            and len(stripped) <= max_chars
            and _ISO_TIMESTAMP_RE.fullmatch(stripped)
        ):
            return stripped
    return _optional_text(value, max_chars=max_chars)


def _reference_metadata(chunk: RetrievedChunk) -> dict[str, Any]:
    metadata = (
        chunk.source_metadata
        if isinstance(chunk.source_metadata, dict)
        else {}
    )
    categories_raw = metadata.get("scam_categories")
    categories: list[str] = []
    if isinstance(categories_raw, list):
        for item in categories_raw[:10]:
            if isinstance(item, str) and item.strip():
                cleaned = sanitize_ai_text(item.strip(), max_chars=32)
                if cleaned:
                    categories.append(cleaned.lower())
    elif isinstance(metadata.get("scam_type"), str):
        cleaned = sanitize_ai_text(metadata["scam_type"].strip(), max_chars=32)
        if cleaned:
            categories.append(cleaned.lower())
    return {
        "publisher": _optional_text(metadata.get("publisher"), max_chars=120),
        "published_at": _optional_timestamp_text(
            metadata.get("published_at"), max_chars=32
        ),
        "document_type": _optional_text(
            metadata.get("document_type"), max_chars=40
        ),
        "scam_categories": tuple(sorted(set(categories))[:10]),
        "language": _optional_text(metadata.get("language"), max_chars=8),
        "approval_status": _optional_text(
            metadata.get("approval_status"), max_chars=16
        ),
        "reference_title": _optional_text(
            metadata.get("reference_title"), max_chars=200
        ),
        "license": _optional_text(metadata.get("license"), max_chars=120),
    }


def _with_references(
    indicators: list[IndicatorMatch],
    campaigns: list[CampaignMatch],
    chunks: list[RetrievedChunk],
) -> tuple[
    list[IndicatorMatch],
    list[CampaignMatch],
    list[RetrievedChunk],
    list[SourceReference],
]:
    references: list[SourceReference] = []
    by_key: dict[tuple[str, str], str] = {}

    def ensure_reference(
        source_type: str,
        source_id: str,
        title: str,
        detail: str,
        source_url: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        key = (source_type, source_id)
        existing = by_key.get(key)
        if existing is not None:
            return existing
        reference_id = f"S{len(references) + 1}"
        clean_title = (
            sanitize_ai_text(title, max_chars=297) or "Retrieved source"
        )
        clean_detail = sanitize_ai_text(detail, max_chars=297) or (
            "Retrieved knowledge source."
        )
        meta = metadata or {}
        references.append(
            SourceReference(
                reference_id=reference_id,
                source_type=source_type,
                source_id=source_id[:128],
                title=clean_title,
                detail=clean_detail,
                source_url=safe_source_url(source_url) if source_url else None,
                publisher=meta.get("publisher"),
                published_at=meta.get("published_at"),
                document_type=meta.get("document_type"),
                scam_categories=tuple(meta.get("scam_categories") or ()),
                language=meta.get("language"),
                approval_status=meta.get("approval_status"),
                reference_title=meta.get("reference_title"),
                license=meta.get("license"),
            )
        )
        by_key[key] = reference_id
        return reference_id

    assigned_indicators: list[IndicatorMatch] = []
    for indicator in indicators:
        safe_value = (
            sanitize_ai_text(indicator.display_value, max_chars=120)
            or "[masked]"
        )
        safe_type = (
            sanitize_ai_text(indicator.indicator_type, max_chars=32)
            or "indicator"
        )
        ref_id = ensure_reference(
            "community_indicator",
            str(indicator.indicator_id),
            f"Community indicator ({safe_type}): {safe_value}",
            "Exact match with an indicator reported by the community.",
        )
        assigned_indicators.append(replace(indicator, reference_id=ref_id))

    assigned_campaigns: list[CampaignMatch] = []
    for campaign in campaigns:
        detail = _REFERENCE_DETAILS.get(
            campaign.match_reason,
            "Related community scam campaign.",
        )
        ref_id = ensure_reference(
            "campaign",
            campaign.campaign_id,
            campaign.title,
            detail,
        )
        assigned_campaigns.append(replace(campaign, reference_id=ref_id))

    assigned_chunks: list[RetrievedChunk] = []
    for chunk in chunks:
        if chunk.source_type == APPROVED_REPORT:
            detail = "Admin-approved community report."
            title = chunk.title or "Approved community report"
            source_url = None
        else:
            detail = "Curated guidance document reviewed by ScamShield."
            title = chunk.title or "Curated guidance"
            raw_url = chunk.source_metadata.get("source_url") if (
                chunk.source_type == CURATED_DOCUMENT
            ) else None
            source_url = raw_url if isinstance(raw_url, str) else None
        ref_id = ensure_reference(
            chunk.source_type,
            str(chunk.source_id),
            title,
            detail,
            source_url,
            _reference_metadata(chunk),
        )
        assigned_chunks.append(replace(chunk, reference_id=ref_id))

    return assigned_indicators, assigned_campaigns, assigned_chunks, references


def retrieve_knowledge_for_scan(
    db: Session,
    scan: Scan,
    embedder: Any = None,
    *,
    config: RetrievalConfig | None = None,
    top_k: int | None = None,
    min_semantic_score: float | None = None,
) -> RetrievalResult:
    """Retrieve related approved knowledge for one stored scan.

    Exact matches use existing community indicators (domain, UPI hash, URL);
    chunk ranking is hybrid semantic + lexical + category + exact mention, with
    a deterministic lexical fallback when embeddings are unavailable or model-
    mismatched. Results are filtered for relevance and diversity before being
    returned. The final diagnostics log line never contains raw input or chunk
    text.
    """
    if config is None:
        config = RetrievalConfig.from_env()
    if top_k is not None or min_semantic_score is not None:
        config = RetrievalConfig(
            top_k=(
                config.top_k
                if top_k is None
                else max(1, min(MAX_TOP_K, int(top_k)))
            ),
            min_semantic_score=(
                config.min_semantic_score
                if min_semantic_score is None
                else max(0.0, min(1.0, float(min_semantic_score)))
            ),
            min_lexical_score=config.min_lexical_score,
            max_chunks_per_document=config.max_chunks_per_document,
        )

    chunks, diagnostics = _rank_chunks(db, scan, embedder, config)
    try:
        indicators = _lookup_indicators(db, scan)
    except Exception as exc:
        # Indicator lookup failures must not hide retrieved knowledge chunks.
        indicators = []
        diagnostics.retrieval_error = (
            diagnostics.retrieval_error or type(exc).__name__
        )
        if diagnostics.reason == "not_started":
            diagnostics.reason = "retrieval_error"
    diagnostics.exact_indicator_matches = len(indicators)
    try:
        campaigns = _campaign_matches(db, scan, indicators, chunks)
    except Exception as exc:
        campaigns = []
        diagnostics.retrieval_error = (
            diagnostics.retrieval_error or type(exc).__name__
        )
    (
        indicators,
        campaigns,
        chunks,
        references,
    ) = _with_references(indicators, campaigns, chunks)

    evidence_sufficient = bool(_findings(scan)) and bool(references)
    result = RetrievalResult(
        indicators=indicators,
        campaigns=campaigns,
        chunks=chunks,
        references=references,
        evidence_sufficient=evidence_sufficient,
        diagnostics=diagnostics,
    )
    try:
        log_payload = result.diagnostics.as_dict()
        log_payload["source_count"] = len(result.references)
        log_payload["evidence_basis"] = result.evidence_basis
        logger.info(
            "AI retrieval diagnostics: %s",
            json.dumps(log_payload, sort_keys=True),
        )
    except Exception:
        # Logging must never break explanation retrieval.
        pass
    return result
