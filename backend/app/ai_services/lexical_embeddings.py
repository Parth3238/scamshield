"""Deterministic local hashing embeddings used when no ML model is installed.

The vectors are L2-normalized feature hashes of word unigrams, bigrams and
character trigrams, with a tiny synonym expansion for common scam terms. They
capture lexical overlap (not deep semantics), need no network or model
download, and are stable across processes because hashing uses blake2b.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from typing import Any

LEXICAL_MODEL_NAME = "scamshield-hashing-v1"
LEXICAL_MODEL_VERSION = "1"
DEFAULT_HASH_DIMENSION = 384

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_MAX_TEXT_CHARS = 20_000

# Extra terms added to a document/query so plain-language user text can match
# curated guidance that uses the formal term (and the other way round).
_SYNONYMS: dict[str, tuple[str, ...]] = {
    "otp": ("otp", "onetime", "password", "code", "secret"),
    "pin": ("pin", "upi", "password", "secret"),
    "cvv": ("cvv", "card", "secret"),
    "kyc": ("kyc", "knowyourcustomer", "verify", "verification", "account"),
    "upi": ("upi", "payment", "pay", "bank", "collect", "qr"),
    "qr": ("qr", "scan", "payment", "upi"),
    "phishing": ("phishing", "fake", "link", "website", "login", "credential"),
    "lottery": ("lottery", "prize", "winner", "reward", "gift", "lucky"),
    "refund": ("refund", "cashback", "reward", "money", "claim"),
    "police": ("police", "cbi", "customs", "authority", "arrest", "government"),
    "arrest": ("arrest", "police", "cbi", "digital", "threat"),
    "shortener": ("shortener", "short", "link", "redirect", "hidden"),
    "redirect": ("redirect", "link", "website", "external", "final"),
    "homoglyph": ("homoglyph", "unicode", "punycode", "lookalike", "fake", "character"),
    "lookalike": ("lookalike", "fake", "misspelled", "similar", "brand", "domain"),
    "urgent": ("urgent", "immediately", "hurry", "today", "pressure"),
    "apk": ("apk", "app", "install", "download", "remote", "anydesk"),
}


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall((text or "").lower()[:_MAX_TEXT_CHARS])


def expand_terms(tokens: list[str]) -> list[str]:
    """Return tokens plus the small built-in scam-term synonym expansion."""
    expanded: list[str] = list(tokens)
    for token in tokens:
        for extra in _SYNONYMS.get(token, ()):
            expanded.append(extra)
    return expanded


def _expanded_tokens(tokens: list[str]) -> list[str]:
    return expand_terms(tokens)


def _features(text: str, dimension: int = DEFAULT_HASH_DIMENSION) -> dict[int, float]:
    tokens = _tokenize(text)
    if not tokens:
        tokens = ["empty"]
    expanded = _expanded_tokens(tokens)
    out: dict[int, float] = {}

    def add(feature: str, weight: float) -> None:
        digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
        value = int.from_bytes(digest, "big")
        index = value % dimension
        sign = 1.0 if (value >> 63) & 1 else -1.0
        out[index] = out.get(index, 0.0) + sign * weight

    for token in expanded:
        add(f"w:{token}", 1.0)
    for left, right in zip(expanded, expanded[1:]):
        add(f"b:{left}_{right}", 0.55)
    for token in expanded:
        if len(token) >= 4:
            for pos in range(len(token) - 2):
                add(f"c:{token[pos:pos + 3]}", 0.2)
        if len(token) >= 6:
            add(f"p:{token[:4]}_{token[-4:]}", 0.25)
    return out


class LexicalEmbeddingService:
    """Offline embedder with the same interface as ``EmbeddingService``."""

    def __init__(
        self,
        *,
        dimension: int = DEFAULT_HASH_DIMENSION,
        model_name: str = LEXICAL_MODEL_NAME,
        model_version: str = LEXICAL_MODEL_VERSION,
        config: Any | None = None,
    ) -> None:
        if isinstance(dimension, bool) or not isinstance(dimension, int) or dimension <= 0:
            raise ValueError("dimension must be a positive integer")
        self.dimension = dimension
        self.model_name = model_name
        self.model_version = model_version
        self.config = config
        self.is_loaded = True

    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        items = list(texts)
        if not items:
            return []
        vectors: list[list[float]] = []
        for text in items:
            if not isinstance(text, str) or not text.strip():
                raise ValueError("texts must contain non-empty strings")
            features = _features(text, self.dimension)
            vector = [features.get(index, 0.0) for index in range(self.dimension)]
            if not any(vector):
                # Extremely unlikely hash collision fallback: still return a
                # valid non-zero unit vector derived from the raw text.
                digest = hashlib.blake2b(
                    text.encode("utf-8"), digest_size=8
                ).digest()
                vector = [0.0] * self.dimension
                vector[int.from_bytes(digest, "big") % self.dimension] = 1.0
            norm = math.sqrt(sum(value * value for value in vector))
            vectors.append([value / norm for value in vector])
        return vectors

    def embed_text(self, text: str) -> list[float]:
        return self.embed_texts([text])[0]

    def describe(self) -> dict[str, Any]:
        return {
            "model_name": self.model_name,
            "model_version": self.model_version,
            "dimension": self.dimension,
            "backend": "lexical",
        }
