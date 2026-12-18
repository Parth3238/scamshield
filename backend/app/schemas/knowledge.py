"""Admin-facing knowledge-base status and reindex response models."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class StoredEmbeddingModelOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model_name: str = Field(min_length=1, max_length=200)
    model_version: str = Field(min_length=1, max_length=64)
    chunks: int = Field(ge=0)


class KnowledgeStatusOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_chunks: int = Field(ge=0)
    searchable_chunks: int = Field(ge=0)
    stale_chunks: int = Field(ge=0)
    document_count: int = Field(ge=0)
    curated_documents: int = Field(ge=0)
    approved_reports: int = Field(ge=0)
    stored_models: list[StoredEmbeddingModelOut] = Field(default_factory=list)
    configured_model: str = Field(min_length=1, max_length=200)
    configured_version: str = Field(min_length=1, max_length=64)
    configured_backend: str = Field(min_length=1, max_length=64)
    needs_reindex: bool = False


class KnowledgeReindexOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    documents_indexed: int = Field(ge=0)
    curated_documents: int = Field(ge=0)
    approved_reports: int = Field(ge=0)
    chunks_written: int = Field(ge=0)
    stale_chunks_removed: int = Field(ge=0)
    duplicates_skipped: int = Field(ge=0)
    embedding_model: str = Field(min_length=1, max_length=200)
    embedding_version: str = Field(min_length=1, max_length=64)
    embedding_backend: str = Field(min_length=1, max_length=64)
