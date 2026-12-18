"""Lazy, configurable embedding service for the knowledge base.

The default backend is sentence-transformers, but it is imported only when a
model is first used. Tests inject a fake model factory, so no model download
or network access happens in automated tests.
"""

from __future__ import annotations

import importlib.util
import math
import os
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .lexical_embeddings import LexicalEmbeddingService

DEFAULT_MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"
DEFAULT_MODEL_VERSION = "1"
DEFAULT_BATCH_SIZE = 32
DEFAULT_BACKEND = "auto"
ALLOWED_BACKENDS = frozenset({"auto", "lexical", "sentence-transformers"})


class EmbeddingError(RuntimeError):
    """Raised when an embedding model cannot be loaded or used."""


@dataclass(frozen=True)
class EmbeddingConfig:
    """Settings for loading and running an embedding model."""

    model_name: str = DEFAULT_MODEL_NAME
    model_version: str = DEFAULT_MODEL_VERSION
    device: str | None = None
    batch_size: int = DEFAULT_BATCH_SIZE
    normalize: bool = True
    backend: str = DEFAULT_BACKEND

    def __post_init__(self) -> None:
        if not isinstance(self.model_name, str) or not self.model_name.strip():
            raise ValueError("EMBEDDING_MODEL must be a non-empty string")
        if not isinstance(self.model_version, str) or not self.model_version.strip():
            raise ValueError("EMBEDDING_MODEL_VERSION must be a non-empty string")
        if self.device is not None and not isinstance(self.device, str):
            raise ValueError("EMBEDDING_DEVICE must be a string or empty")
        if isinstance(self.batch_size, bool) or not isinstance(self.batch_size, int):
            raise ValueError("EMBEDDING_BATCH_SIZE must be a whole number")
        if self.batch_size < 1:
            raise ValueError("EMBEDDING_BATCH_SIZE must be at least 1")
        if not isinstance(self.backend, str) or self.backend not in ALLOWED_BACKENDS:
            raise ValueError(
                "EMBEDDING_BACKEND must be auto, lexical or sentence-transformers"
            )

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "EmbeddingConfig":
        """Read embedding settings from environment variables."""
        env = os.environ if environ is None else environ
        model = (env.get("EMBEDDING_MODEL") or "").strip() or DEFAULT_MODEL_NAME
        version = (
            env.get("EMBEDDING_MODEL_VERSION") or ""
        ).strip() or DEFAULT_MODEL_VERSION
        device_raw = (env.get("EMBEDDING_DEVICE") or "").strip()
        device = device_raw or None

        batch_raw = (env.get("EMBEDDING_BATCH_SIZE") or "").strip()
        if batch_raw:
            try:
                batch_size = int(batch_raw)
            except ValueError as exc:
                raise ValueError(
                    "EMBEDDING_BATCH_SIZE must be a whole number"
                ) from exc
        else:
            batch_size = DEFAULT_BATCH_SIZE

        normalize_raw = (env.get("EMBEDDING_NORMALIZE") or "").strip().lower()
        normalize = normalize_raw not in ("0", "false", "no", "off")
        backend = (
            (env.get("EMBEDDING_BACKEND") or "").strip().lower() or DEFAULT_BACKEND
        )
        if backend not in ALLOWED_BACKENDS:
            raise ValueError(
                "EMBEDDING_BACKEND must be auto, lexical or sentence-transformers"
            )

        return cls(
            model_name=model,
            model_version=version,
            device=device,
            batch_size=batch_size,
            normalize=normalize,
            backend=backend,
        )


ModelFactory = Callable[[EmbeddingConfig], Any]


def _default_model_factory(config: EmbeddingConfig) -> Any:
    """Import and construct the optional sentence-transformers model lazily."""
    try:
        from sentence_transformers import SentenceTransformer
    except ImportError as exc:
        raise EmbeddingError(
            "sentence-transformers is not installed. Install the optional AI "
            "dependencies with: pip install -r requirements-ai.txt"
        ) from exc
    try:
        return SentenceTransformer(config.model_name, device=config.device)
    except Exception as exc:
        raise EmbeddingError(
            f"Could not load embedding model {config.model_name!r}: {type(exc).__name__}"
        ) from exc


def _coerce_vectors(raw: Any, expected_count: int) -> list[list[float]]:
    """Convert model output (lists or numpy arrays) to validated float lists."""
    if hasattr(raw, "tolist"):
        raw = raw.tolist()
    if raw is None or isinstance(raw, (str, bytes)):
        raise EmbeddingError("Embedding model returned an invalid result")

    try:
        rows = list(raw)
    except TypeError as exc:
        raise EmbeddingError("Embedding model returned an invalid result") from exc

    if expected_count == 1 and rows and isinstance(rows[0], (int, float)):
        rows = [rows]
    if len(rows) != expected_count:
        raise EmbeddingError(
            "Embedding model returned the wrong number of vectors "
            f"(expected {expected_count}, got {len(rows)})"
        )

    out: list[list[float]] = []
    for row in rows:
        if isinstance(row, (str, bytes)):
            raise EmbeddingError("Embedding model returned a non-numeric vector")
        try:
            vector = [float(value) for value in row]
        except (TypeError, ValueError) as exc:
            raise EmbeddingError("Embedding model returned a non-numeric vector") from exc
        if not vector:
            raise EmbeddingError("Embedding model returned an empty vector")
        if not all(math.isfinite(value) for value in vector):
            raise EmbeddingError("Embedding model returned a non-finite value")
        out.append(vector)
    return out


class EmbeddingService:
    """Lazily loaded embedding model with injectable model construction."""

    def __init__(
        self,
        config: EmbeddingConfig | None = None,
        *,
        model_factory: ModelFactory | None = None,
    ) -> None:
        self._config = config or EmbeddingConfig.from_env()
        self._model_factory = model_factory or _default_model_factory
        self._model: Any | None = None
        self._lock = threading.Lock()

    @classmethod
    def from_env(
        cls,
        *,
        model_factory: ModelFactory | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> "EmbeddingService":
        return cls(
            EmbeddingConfig.from_env(environ),
            model_factory=model_factory,
        )

    @property
    def config(self) -> EmbeddingConfig:
        return self._config

    @property
    def model_name(self) -> str:
        return self._config.model_name

    @property
    def model_version(self) -> str:
        return self._config.model_version

    @property
    def is_loaded(self) -> bool:
        return self._model is not None

    def load_model(self) -> Any:
        """Load and cache the model once, on first use."""
        if self._model is not None:
            return self._model
        with self._lock:
            if self._model is None:
                try:
                    self._model = self._model_factory(self._config)
                except EmbeddingError:
                    raise
                except Exception as exc:
                    raise EmbeddingError(
                        "Could not load embedding model: "
                        f"{type(exc).__name__}"
                    ) from exc
                if self._model is None:
                    raise EmbeddingError("Embedding model factory returned None")
        return self._model

    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        """Embed a sequence of non-empty strings, loading the model lazily."""
        items = list(texts)
        if not items:
            return []
        for text in items:
            if not isinstance(text, str) or not text.strip():
                raise ValueError("texts must contain non-empty strings")

        model = self.load_model()
        try:
            raw = model.encode(
                items,
                normalize_embeddings=self._config.normalize,
                batch_size=self._config.batch_size,
            )
        except Exception as exc:
            raise EmbeddingError(
                f"Embedding model failed: {type(exc).__name__}"
            ) from exc
        return _coerce_vectors(raw, len(items))

    def embed_text(self, text: str) -> list[float]:
        """Embed one non-empty string."""
        vectors = self.embed_texts([text])
        return vectors[0]


def sentence_transformers_available() -> bool:
    """True when the optional sentence-transformers package can be imported."""
    try:
        return importlib.util.find_spec("sentence_transformers") is not None
    except (ImportError, ValueError):
        return False


def build_embedding_service(
    config: EmbeddingConfig | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> Any:
    """Return the configured embedder, falling back to offline hashing.

    ``EMBEDDING_BACKEND`` controls the choice:
    - ``auto`` (default): sentence-transformers when installed, else lexical.
    - ``lexical``: always the deterministic offline hashing embedder.
    - ``sentence-transformers``: always the ML model (fails if not installed).

    The fallback makes ingestion and retrieval work on a fresh machine with
    no model download. Switching backends requires reindexing so stored chunk
    vectors and query vectors come from the same model.
    """
    resolved = config or EmbeddingConfig.from_env(environ)
    if resolved.backend == "lexical":
        return LexicalEmbeddingService(config=resolved)
    if resolved.backend == "sentence-transformers":
        return EmbeddingService(resolved)
    if sentence_transformers_available():
        return EmbeddingService(resolved)
    return LexicalEmbeddingService(config=resolved)
