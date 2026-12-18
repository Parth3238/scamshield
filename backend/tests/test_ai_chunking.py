"""Unit tests for deterministic knowledge-base text chunking."""

from __future__ import annotations

import pytest

from app.ai_services.chunking import TextChunk, chunk_text


def test_empty_and_whitespace_text_returns_no_chunks():
    assert chunk_text("") == []
    assert chunk_text("   \n\t\r\n  ") == []


def test_short_text_returns_one_chunk_with_exact_offsets():
    text = "  hello world  "
    chunks = chunk_text(text, max_chars=100, overlap_chars=10)
    assert chunks == [
        TextChunk(index=0, text="hello world", start_char=2, end_char=13)
    ]


def test_line_endings_are_normalized_and_offsets_match_normalized_text():
    text = "first line\r\nsecond line\rthird line"
    chunks = chunk_text(text, max_chars=100, overlap_chars=10)
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    assert len(chunks) == 1
    chunk = chunks[0]
    assert chunk.text == normalized
    assert normalized[chunk.start_char : chunk.end_char] == chunk.text


def test_long_text_splits_into_bounded_overlapping_chunks():
    paragraphs = [
        f"Paragraph {i} contains warning signs and safety advice. " * 3
        for i in range(5)
    ]
    text = "\n\n".join(paragraphs).strip()
    chunks = chunk_text(text, max_chars=160, overlap_chars=30)

    assert len(chunks) > 1
    assert [c.index for c in chunks] == list(range(len(chunks)))
    for chunk in chunks:
        assert 1 <= len(chunk.text) <= 160
        assert chunk.text == chunk.text.strip()
        assert text[chunk.start_char : chunk.end_char] == chunk.text
    for previous, current in zip(chunks, chunks[1:]):
        assert current.start_char < previous.end_char
        assert current.start_char > previous.start_char
    assert chunks[0].start_char == 0
    assert chunks[-1].end_char == len(text)


def test_prefers_natural_boundaries_when_available():
    text = ("A" * 40 + ". ") + ("B" * 40 + ". ") + ("C" * 40)
    chunks = chunk_text(text, max_chars=60, overlap_chars=0)
    assert chunks[0].text == "A" * 40 + "."
    assert chunks[0].end_char == 41


def test_overlap_can_be_zero():
    text = "x" * 25
    chunks = chunk_text(text, max_chars=10, overlap_chars=0)
    assert [c.text for c in chunks] == ["x" * 10, "x" * 10, "x" * 5]
    assert [c.start_char for c in chunks] == [0, 10, 20]


def test_large_whitespace_runs_make_progress():
    text = "word " * 200
    chunks = chunk_text(text, max_chars=60, overlap_chars=10)
    assert chunks
    assert all(c.text for c in chunks)
    assert len(chunks) < 200


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_chars": 0},
        {"max_chars": -5},
        {"max_chars": 10, "overlap_chars": 10},
        {"max_chars": 10, "overlap_chars": 11},
        {"max_chars": 10, "overlap_chars": -1},
    ],
)
def test_invalid_chunk_settings_raise(kwargs):
    with pytest.raises(ValueError):
        chunk_text("some text", **kwargs)


def test_non_string_text_raises_type_error():
    with pytest.raises(TypeError):
        chunk_text(None)  # type: ignore[arg-type]
