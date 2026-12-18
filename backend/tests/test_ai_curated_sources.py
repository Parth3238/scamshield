"""Tests for the strict curated knowledge-base manifest loader."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from app.ai_services.curated_sources import (
    CuratedSourceError,
    load_curated_documents,
)
from app.ai_services.documents import CURATED_DOCUMENT


def _entry(**overrides):
    entry = {
        "document_id": "curated-test-doc",
        "title": "Curated test document",
        "path": "curated/test.md",
        "publisher": "ScamShield",
        "source_url": "https://www.cybercrime.gov.in/",
        "version": "1",
        "tags": ["test", "safety"],
    }
    entry.update(overrides)
    return entry


def _write_manifest(tmp_path: Path, entries, *, version="1", extra_root=None):
    data = {"version": version, "documents": entries}
    if extra_root:
        data.update(extra_root)
    path = tmp_path / "manifest.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _write_doc(tmp_path: Path, relative="curated/test.md", content="Useful safety guidance."):
    path = tmp_path / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_default_manifest_loads_curated_documents():
    documents = load_curated_documents()
    assert len(documents) == 7
    ids = {doc.document_id for doc in documents}
    assert "curated-upi-payment-safety" in ids
    for doc in documents:
        assert doc.source_type == CURATED_DOCUMENT
        assert doc.source_id == doc.document_id
        assert doc.title
        assert doc.content.strip()
        assert doc.metadata["curation"] == "explicit_manifest"
        assert doc.metadata["manifest_version"] == "1"
        assert doc.metadata["publisher"]
        assert doc.metadata["source_url"].startswith("https://")
        assert doc.metadata["source_content_sha256"]


def test_only_documents_listed_in_manifest_are_loaded(tmp_path):
    _write_doc(tmp_path, "curated/listed.md", "Listed content.")
    _write_doc(tmp_path, "curated/unlisted.md", "Must never be loaded.")
    manifest = _write_manifest(
        tmp_path, [_entry(path="curated/listed.md")]
    )

    documents = load_curated_documents(manifest)
    assert [doc.document_id for doc in documents] == ["curated-test-doc"]
    assert documents[0].content == "Listed content."
    assert documents[0].metadata["relative_path"] == "curated/listed.md"


def test_empty_manifest_documents_list_is_allowed(tmp_path):
    manifest = _write_manifest(tmp_path, [])
    assert load_curated_documents(manifest) == []


def test_path_traversal_is_rejected(tmp_path):
    outside = tmp_path / "outside.md"
    outside.write_text("secret", encoding="utf-8")
    sub = tmp_path / "sub"
    sub.mkdir()
    manifest = _write_manifest(sub, [_entry(path="../outside.md")])
    with pytest.raises(CuratedSourceError):
        load_curated_documents(manifest)


def test_absolute_path_is_rejected(tmp_path):
    doc = _write_doc(tmp_path, "curated/test.md")
    manifest = _write_manifest(tmp_path, [_entry(path=str(doc))])
    with pytest.raises(CuratedSourceError):
        load_curated_documents(manifest)


def test_unknown_fields_and_extra_root_keys_are_rejected(tmp_path):
    _write_doc(tmp_path)
    manifest = _write_manifest(tmp_path, [_entry(extra="nope")])
    with pytest.raises(CuratedSourceError):
        load_curated_documents(manifest)

    manifest = _write_manifest(
        tmp_path, [_entry()], extra_root={"surprise": True}
    )
    with pytest.raises(CuratedSourceError):
        load_curated_documents(manifest)


def test_missing_required_field_is_rejected(tmp_path):
    _write_doc(tmp_path)
    entry = _entry()
    del entry["publisher"]
    manifest = _write_manifest(tmp_path, [entry])
    with pytest.raises(CuratedSourceError):
        load_curated_documents(manifest)


def test_duplicate_document_ids_are_rejected(tmp_path):
    _write_doc(tmp_path, "curated/one.md", "one")
    _write_doc(tmp_path, "curated/two.md", "two")
    manifest = _write_manifest(
        tmp_path,
        [
            _entry(path="curated/one.md"),
            _entry(path="curated/two.md"),
        ],
    )
    with pytest.raises(CuratedSourceError):
        load_curated_documents(manifest)


@pytest.mark.parametrize(
    "overrides",
    [
        {"source_url": "not-a-url"},
        {"source_url": "ftp://example.com/doc"},
        {"path": "curated/missing.md"},
        {"path": "curated/file.pdf"},
        {"tags": "not-a-list"},
        {"title": ""},
    ],
)
def test_invalid_entries_are_rejected(tmp_path, overrides):
    _write_doc(tmp_path)
    manifest = _write_manifest(tmp_path, [_entry(**overrides)])
    with pytest.raises(CuratedSourceError):
        load_curated_documents(manifest)


def test_empty_document_file_is_rejected(tmp_path):
    _write_doc(tmp_path, content="   \n")
    manifest = _write_manifest(tmp_path, [_entry()])
    with pytest.raises(CuratedSourceError):
        load_curated_documents(manifest)


def test_invalid_yaml_and_missing_manifest_are_rejected(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("documents: [unterminated", encoding="utf-8")
    with pytest.raises(CuratedSourceError):
        load_curated_documents(bad)
    with pytest.raises(CuratedSourceError):
        load_curated_documents(tmp_path / "does-not-exist.yaml")
