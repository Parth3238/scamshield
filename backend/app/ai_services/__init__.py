"""Independent knowledge-base / RAG services for ScamShield.

This package never imports or modifies scoring logic. Embedding models are
loaded lazily, and all modules are usable without an LLM.
"""

from .chunking import DEFAULT_CHUNK_SIZE, DEFAULT_OVERLAP, TextChunk, chunk_text
from .curated_sources import (
    CuratedSourceError,
    load_curated_documents,
)
from .documents import (
    ALLOWED_SOURCE_TYPES,
    APPROVED_REPORT,
    CURATED_DOCUMENT,
    KnowledgeDocument,
)
from .embeddings import (
    ALLOWED_BACKENDS,
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    EmbeddingConfig,
    EmbeddingError,
    EmbeddingService,
    build_embedding_service,
)
from .lexical_embeddings import LexicalEmbeddingService
from .ingestion import (
    EmbeddingOutputError,
    KnowledgeIngestionService,
    ReindexResult,
    SourceNotAllowedError,
    documents_from_approved_reports,
    index_approved_report,
    reindex_knowledge_base,
    report_document_id,
)
from .store import get_retrievable_chunks
from .sanitize import (
    safe_source_url,
    sanitize_ai_text,
    sanitize_scan_input_for_ai,
    sanitize_url,
    strip_sensitive_url_parts,
)
from .retrieval import (
    CampaignMatch,
    IndicatorMatch,
    RetrievalConfig,
    RetrievalDiagnostics,
    RetrievalResult,
    RetrievedChunk,
    SourceReference,
    retrieve_knowledge_for_scan,
)
from .llm import (
    DEFAULT_GROQ_MODEL,
    DEFAULT_TIMEOUT_SECONDS,
    LLMError,
    LLMProvider,
    LLMRateLimitError,
    GroqConfig,
    GroqProvider,
    ai_explanations_enabled,
)
from .explanation import (
    DEFAULT_LANGUAGE,
    INSUFFICIENT_EVIDENCE_STATEMENT,
    InvalidLLMOutputError,
    LLMExplanationDraft,
    SCAN_ONLY_STATEMENT,
    SUPPORTED_LANGUAGES,
    build_explanation_prompts,
    parse_explanation_response,
    sanitize_explanation_draft,
)

__all__ = [
    "ALLOWED_BACKENDS",
    "ALLOWED_SOURCE_TYPES",
    "APPROVED_REPORT",
    "CURATED_DOCUMENT",
    "CampaignMatch",
    "CuratedSourceError",
    "DEFAULT_CHUNK_SIZE",
    "DEFAULT_LANGUAGE",
    "DEFAULT_MODEL_NAME",
    "DEFAULT_MODEL_VERSION",
    "DEFAULT_GROQ_MODEL",
    "DEFAULT_OVERLAP",
    "DEFAULT_TIMEOUT_SECONDS",
    "EmbeddingConfig",
    "EmbeddingError",
    "EmbeddingOutputError",
    "EmbeddingService",
    "INSUFFICIENT_EVIDENCE_STATEMENT",
    "IndicatorMatch",
    "InvalidLLMOutputError",
    "KnowledgeDocument",
    "KnowledgeIngestionService",
    "LexicalEmbeddingService",
    "LLMError",
    "LLMExplanationDraft",
    "LLMProvider",
    "LLMRateLimitError",
    "GroqConfig",
    "GroqProvider",
    "ReindexResult",
    "RetrievalConfig",
    "RetrievalDiagnostics",
    "RetrievalResult",
    "RetrievedChunk",
    "SCAN_ONLY_STATEMENT",
    "SUPPORTED_LANGUAGES",
    "SourceNotAllowedError",
    "SourceReference",
    "TextChunk",
    "ai_explanations_enabled",
    "build_embedding_service",
    "build_explanation_prompts",
    "chunk_text",
    "documents_from_approved_reports",
    "get_retrievable_chunks",
    "index_approved_report",
    "load_curated_documents",
    "parse_explanation_response",
    "reindex_knowledge_base",
    "report_document_id",
    "retrieve_knowledge_for_scan",
    "safe_source_url",
    "sanitize_ai_text",
    "sanitize_explanation_draft",
    "sanitize_scan_input_for_ai",
    "sanitize_url",
    "strip_sensitive_url_parts",
]
