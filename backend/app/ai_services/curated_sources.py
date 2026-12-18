"""Load explicitly curated security documents from a strict manifest.

Only files listed in the manifest enter the knowledge base. Paths must stay
inside the manifest directory, and every entry is validated before reading.
"""

from __future__ import annotations

import datetime
import hashlib
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from .documents import CURATED_DOCUMENT, KnowledgeDocument

DATA_DIR = Path(__file__).parent / "data"
DEFAULT_MANIFEST_PATH = DATA_DIR / "curated_documents.yaml"

_ROOT_KEYS = {"version", "documents"}
_ENTRY_KEYS = {
    "document_id",
    "title",
    "path",
    "publisher",
    "source_url",
    "version",
    "tags",
    "published_at",
    "document_type",
    "scam_categories",
    "language",
    "approval_status",
    "reference_title",
    "license",
}
_REQUIRED_ENTRY_KEYS = {
    "document_id",
    "title",
    "path",
    "publisher",
    "source_url",
    "version",
}
_ALLOWED_SUFFIXES = {".md", ".txt"}
ALLOWED_DOCUMENT_TYPES = frozenset(
    {
        "curated_guidance",
        "official_advisory_summary",
        "research_summary",
        "scam_pattern_guide",
    }
)
ALLOWED_SCAM_CATEGORIES = frozenset(
    {
        "phishing",
        "upi_fraud",
        "fake_kyc",
        "lottery",
        "digital_arrest",
        "investment",
        "job",
        "tech_support",
        "sextortion",
        "other",
    }
)
DEFAULT_DOCUMENT_TYPE = "curated_guidance"
DEFAULT_LANGUAGE = "en"
_LANGUAGE_RE = re.compile(r"^[a-z]{2,3}$")


class CuratedSourceError(ValueError):
    """Raised when the curated manifest or one of its documents is invalid."""


def _require_text(value: Any, field: str, *, max_len: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CuratedSourceError(f"{field} must be a non-empty string")
    text = value.strip()
    if len(text) > max_len:
        raise CuratedSourceError(f"{field} is longer than {max_len} characters")
    return text


def _validate_url(value: Any, document_id: str) -> str:
    url = _require_text(value, f"{document_id}.source_url", max_len=500)
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise CuratedSourceError(
            f"{document_id}.source_url must be an http or https URL"
        )
    return url


def _validate_date(value: Any, field: str) -> str | None:
    if value is None:
        return None
    text = _require_text(value, field, max_len=32)
    try:
        datetime.date.fromisoformat(text)
    except ValueError as exc:
        raise CuratedSourceError(f"{field} must be an ISO date (YYYY-MM-DD)") from exc
    return text


def _validate_optional_text(value: Any, field: str, *, max_len: int) -> str | None:
    if value is None:
        return None
    return _require_text(value, field, max_len=max_len)


def _resolve_document_path(base_dir: Path, raw_path: Any, document_id: str) -> Path:
    rel = _require_text(raw_path, f"{document_id}.path", max_len=300)
    rel_path = Path(rel)
    if rel_path.is_absolute() or rel_path.drive:
        raise CuratedSourceError(
            f"{document_id}.path must be relative to the curated directory"
        )
    if ".." in rel_path.parts:
        raise CuratedSourceError(
            f"{document_id}.path must not leave the curated directory"
        )
    if rel_path.suffix.lower() not in _ALLOWED_SUFFIXES:
        raise CuratedSourceError(
            f"{document_id}.path must be a .md or .txt document"
        )

    root = base_dir.resolve()
    candidate = (base_dir / rel_path).resolve()
    if not candidate.is_relative_to(root):
        raise CuratedSourceError(
            f"{document_id}.path must stay inside the curated directory"
        )
    if not candidate.is_file():
        raise CuratedSourceError(f"Curated document not found: {rel}")
    return candidate


def load_curated_documents(
    manifest_path: str | Path | None = None,
) -> list[KnowledgeDocument]:
    """Load and validate every document explicitly listed in the manifest."""
    manifest = Path(manifest_path) if manifest_path is not None else DEFAULT_MANIFEST_PATH
    try:
        raw_text = manifest.read_text(encoding="utf-8")
    except OSError as exc:
        raise CuratedSourceError(f"Cannot read curated manifest: {manifest}") from exc
    try:
        # Only yaml.safe_load: manifests must never construct Python objects.
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise CuratedSourceError("Curated manifest is not valid YAML") from exc

    if not isinstance(data, dict) or set(data.keys()) != _ROOT_KEYS:
        raise CuratedSourceError(
            "Curated manifest must contain exactly 'version' and 'documents'"
        )
    manifest_version = _require_text(data.get("version"), "version", max_len=32)
    entries = data.get("documents")
    if not isinstance(entries, list):
        raise CuratedSourceError("Curated manifest 'documents' must be a list")

    base_dir = manifest.parent
    documents: list[KnowledgeDocument] = []
    seen_ids: set[str] = set()

    for position, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise CuratedSourceError(f"Document entry {position} must be a mapping")
        keys = set(entry.keys())
        unknown = keys - _ENTRY_KEYS
        if unknown:
            raise CuratedSourceError(
                f"Document entry {position} has unknown fields: {sorted(unknown)}"
            )
        missing = _REQUIRED_ENTRY_KEYS - keys
        if missing:
            raise CuratedSourceError(
                f"Document entry {position} is missing fields: {sorted(missing)}"
            )

        document_id = _require_text(
            entry.get("document_id"), "document_id", max_len=64
        )
        if document_id in seen_ids:
            raise CuratedSourceError(f"Duplicate document_id: {document_id}")
        seen_ids.add(document_id)

        title = _require_text(entry.get("title"), f"{document_id}.title", max_len=200)
        publisher = _require_text(
            entry.get("publisher"), f"{document_id}.publisher", max_len=200
        )
        source_url = _validate_url(entry.get("source_url"), document_id)
        source_version = _require_text(
            str(entry.get("version")), f"{document_id}.version", max_len=64
        )

        tags_raw = entry.get("tags", [])
        if not isinstance(tags_raw, list) or not all(
            isinstance(tag, str) and tag.strip() for tag in tags_raw
        ):
            raise CuratedSourceError(f"{document_id}.tags must be a list of strings")
        tags = sorted({tag.strip() for tag in tags_raw})

        document_type = (
            str(entry.get("document_type") or DEFAULT_DOCUMENT_TYPE).strip()
        )
        if document_type not in ALLOWED_DOCUMENT_TYPES:
            raise CuratedSourceError(
                f"{document_id}.document_type must be one of "
                f"{sorted(ALLOWED_DOCUMENT_TYPES)}"
            )

        categories_raw = entry.get("scam_categories", [])
        if not isinstance(categories_raw, list) or not all(
            isinstance(category, str) and category.strip()
            for category in categories_raw
        ):
            raise CuratedSourceError(
                f"{document_id}.scam_categories must be a list of strings"
            )
        scam_categories = sorted(
            {category.strip() for category in categories_raw}
        )
        unknown_categories = set(scam_categories) - ALLOWED_SCAM_CATEGORIES
        if unknown_categories:
            raise CuratedSourceError(
                f"{document_id}.scam_categories has unknown values: "
                f"{sorted(unknown_categories)}"
            )

        language = str(entry.get("language") or DEFAULT_LANGUAGE).strip().lower()
        if not _LANGUAGE_RE.fullmatch(language):
            raise CuratedSourceError(
                f"{document_id}.language must be a 2-3 letter language code"
            )

        approval_status = str(entry.get("approval_status") or "approved").strip().lower()
        if approval_status != "approved":
            raise CuratedSourceError(
                f"{document_id}.approval_status must be 'approved' for curated documents"
            )

        published_at = _validate_date(
            entry.get("published_at"), f"{document_id}.published_at"
        )
        reference_title = _validate_optional_text(
            entry.get("reference_title"),
            f"{document_id}.reference_title",
            max_len=300,
        )
        license_text = _validate_optional_text(
            entry.get("license"), f"{document_id}.license", max_len=120
        )

        path = _resolve_document_path(base_dir, entry.get("path"), document_id)
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise CuratedSourceError(
                f"Could not read curated document: {document_id}"
            ) from exc
        if not content.strip():
            raise CuratedSourceError(f"Curated document is empty: {document_id}")

        relative_path = path.relative_to(base_dir.resolve()).as_posix()
        metadata = {
            "curation": "explicit_manifest",
            "manifest_version": manifest_version,
            "publisher": publisher,
            "source_url": source_url,
            "source_version": source_version,
            "tags": tags,
            "relative_path": relative_path,
            "document_type": document_type,
            "scam_categories": scam_categories,
            "language": language,
            "approval_status": approval_status,
            "published_at": published_at,
            "reference_title": reference_title,
            "license": license_text,
            "source_content_sha256": hashlib.sha256(
                content.encode("utf-8")
            ).hexdigest(),
        }
        documents.append(
            KnowledgeDocument(
                document_id=document_id,
                source_type=CURATED_DOCUMENT,
                source_id=document_id,
                title=title,
                content=content,
                metadata=metadata,
            )
        )

    return documents
