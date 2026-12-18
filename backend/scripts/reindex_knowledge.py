"""Reindex the ScamShield knowledge base.

Indexes explicitly curated documents from the manifest and community reports
that are currently approved. Pending/rejected reports and user scans are never
indexed. The default embedder is sentence-transformers when installed, else a
deterministic offline hashing embedder, so reindexing works without a model
download.

Usage (from backend/):
    python scripts/reindex_knowledge.py
    python scripts/reindex_knowledge.py --backend lexical
    python scripts/reindex_knowledge.py --curated-only
    python scripts/reindex_knowledge.py --reports-only
    python scripts/reindex_knowledge.py --manifest path/to/manifest.yaml
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import replace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.ai_services import (  # noqa: E402
    ALLOWED_BACKENDS,
    DEFAULT_CHUNK_SIZE,
    DEFAULT_OVERLAP,
    CuratedSourceError,
    EmbeddingConfig,
    EmbeddingError,
    build_embedding_service,
    reindex_knowledge_base,
)
from app.core.database import SessionLocal  # noqa: E402


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Reindex curated official documents and admin-approved community "
            "reports into knowledge_chunks."
        )
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--curated-only",
        action="store_true",
        help="only reindex curated documents (do not touch report chunks)",
    )
    group.add_argument(
        "--reports-only",
        action="store_true",
        help="only reindex approved community reports (do not touch curated chunks)",
    )
    parser.add_argument(
        "--manifest",
        default=None,
        help="optional path to a curated documents manifest",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="override EMBEDDING_MODEL for this run",
    )
    parser.add_argument(
        "--model-version",
        default=None,
        help="override EMBEDDING_MODEL_VERSION for this run",
    )
    parser.add_argument(
        "--backend",
        choices=sorted(ALLOWED_BACKENDS),
        default=None,
        help=(
            "override EMBEDDING_BACKEND (auto, lexical or "
            "sentence-transformers)"
        ),
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_CHUNK_SIZE,
        help=f"maximum characters per chunk (default {DEFAULT_CHUNK_SIZE})",
    )
    parser.add_argument(
        "--overlap",
        type=int,
        default=DEFAULT_OVERLAP,
        help=f"overlap between chunks in characters (default {DEFAULT_OVERLAP})",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    config = EmbeddingConfig.from_env()
    if args.model:
        config = replace(config, model_name=args.model.strip())
    if args.model_version:
        config = replace(config, model_version=args.model_version.strip())
    if args.backend:
        config = replace(config, backend=args.backend)
    embedder = build_embedding_service(config)

    include_curated = not args.reports_only
    include_reports = not args.curated_only

    db = SessionLocal()
    try:
        result = reindex_knowledge_base(
            db,
            embedder,
            manifest_path=args.manifest,
            include_curated=include_curated,
            include_reports=include_reports,
            chunk_size=args.chunk_size,
            overlap_chars=args.overlap,
        )
    except (CuratedSourceError, EmbeddingError, ValueError) as exc:
        db.rollback()
        print(f"Reindex failed: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        db.rollback()
        print(f"Reindex failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    finally:
        db.close()

    print("Knowledge-base reindex complete.")
    print(f"  embedding model: {getattr(embedder, 'model_name', 'unknown')}")
    print(f"  embedding version: {getattr(embedder, 'model_version', 'unknown')}")
    print(f"  documents indexed: {result.documents_indexed}")
    print(f"  curated documents: {result.curated_documents}")
    print(f"  approved reports: {result.approved_reports}")
    print(f"  chunks written: {result.chunks_written}")
    print(f"  duplicates skipped: {result.duplicates_skipped}")
    print(f"  stale chunks removed: {result.stale_chunks_removed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
