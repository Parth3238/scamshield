"""Document value type and allowed knowledge-base source types."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

APPROVED_REPORT = "approved_report"
CURATED_DOCUMENT = "curated_document"
ALLOWED_SOURCE_TYPES = frozenset({APPROVED_REPORT, CURATED_DOCUMENT})


@dataclass(frozen=True)
class KnowledgeDocument:
    """A source document eligible for chunking and embedding."""

    document_id: str
    source_type: str
    source_id: str
    title: str
    content: str
    metadata: dict[str, Any] = field(default_factory=dict)
