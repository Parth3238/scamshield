"""Deterministic text chunking for the knowledge base.

Chunking is intentionally dependency-free and deterministic so it can be
unit-tested without a database, model, or network access.
"""

from __future__ import annotations

from dataclasses import dataclass

DEFAULT_CHUNK_SIZE = 1000
DEFAULT_OVERLAP = 150


@dataclass(frozen=True)
class TextChunk:
    """One chunk of normalized text with offsets into the normalized text."""

    index: int
    text: str
    start_char: int
    end_char: int


def _choose_end(text: str, start: int, hard_end: int, max_chars: int) -> int:
    """Pick a natural boundary in the second half of the window when possible."""
    min_cut = start + max(1, max_chars // 2)
    if min_cut >= hard_end:
        return hard_end

    # Prefer paragraph breaks, then lines, sentence endings, and spaces.
    for separator in ("\n\n", "\n", ". ", "? ", "! ", " "):
        found = text.rfind(separator, min_cut, hard_end)
        if found != -1:
            cut = found + len(separator)
            if cut > start:
                return cut
    return hard_end


def chunk_text(
    text: str,
    *,
    max_chars: int = DEFAULT_CHUNK_SIZE,
    overlap_chars: int = DEFAULT_OVERLAP,
) -> list[TextChunk]:
    """Split text into overlapping chunks of at most ``max_chars`` characters.

    Line endings are normalized to ``\\n`` first, and whitespace-only input
    returns an empty list. Offsets point into that normalized text and each
    chunk's ``text`` is exactly ``normalized[start_char:end_char]`` with no
    leading or trailing whitespace.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if max_chars <= 0:
        raise ValueError("max_chars must be greater than 0")
    if overlap_chars < 0:
        raise ValueError("overlap_chars must be 0 or greater")
    if overlap_chars >= max_chars:
        raise ValueError("overlap_chars must be smaller than max_chars")

    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    length = len(normalized)
    chunks: list[TextChunk] = []
    cursor = 0

    while cursor < length:
        hard_end = min(cursor + max_chars, length)
        end = (
            _choose_end(normalized, cursor, hard_end, max_chars)
            if hard_end < length
            else length
        )
        if end <= cursor:
            end = hard_end

        start = cursor
        while start < end and normalized[start].isspace():
            start += 1
        stop = end
        while stop > start and normalized[stop - 1].isspace():
            stop -= 1

        if stop > start:
            chunks.append(
                TextChunk(
                    index=len(chunks),
                    text=normalized[start:stop],
                    start_char=start,
                    end_char=stop,
                )
            )

        if end >= length:
            break
        next_cursor = end - overlap_chars
        if next_cursor <= cursor:
            next_cursor = end
        cursor = next_cursor

    return chunks
