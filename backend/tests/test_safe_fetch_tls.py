"""TLS observation and scan-note tests for the safe fetcher."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.routes_scan import _tls_notes, get_fetch_function
from app.core.database import get_db
from app.main import app
from app.services.safe_fetch import FetchResult, safe_fetch
from app.services.safe_fetch import _extract_tls_details


class FakeSSLObject:
    def getpeercert(self):
        return {
            "notAfter": "Jun  1 12:00:00 2030 GMT",
            "issuer": ((("commonName", "Example CA"),),),
        }


class FakeNetworkStream:
    def __init__(self, ssl_object):
        self.ssl_object = ssl_object

    def get_extra_info(self, key):
        return self.ssl_object if key == "ssl_object" else None


class FakeResponse:
    def __init__(self, ssl_object):
        self.extensions = {"network_stream": FakeNetworkStream(ssl_object)}


def _make_test_db():
    from tests.db_helper import make_test_engine, make_testing_session

    engine = make_test_engine()
    return engine, make_testing_session(engine)


def test_mock_transport_has_no_observed_tls_details():
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text="ok"))
    result = safe_fetch(
        "https://example.com/",
        transport=transport,
        resolver=lambda host: ["93.184.216.34"],
    )
    assert result.status_code == 200
    assert result.tls_verified is None
    assert result.tls_expires_at is None
    assert result.tls_issuer is None


def test_extract_tls_details_reads_certificate_metadata():
    verified, expires_at, issuer = _extract_tls_details(
        FakeResponse(FakeSSLObject()), "https://example.com/"
    )
    assert verified is True
    assert expires_at == "2030-06-01"
    assert issuer == "Example CA"


def test_extract_tls_details_ignores_missing_or_non_tls_streams():
    assert _extract_tls_details(
        FakeResponse(None), "https://example.com/"
    ) == (None, None, None)
    assert _extract_tls_details(object(), "https://example.com/") == (
        None,
        None,
        None,
    )
    assert _extract_tls_details(
        FakeResponse(FakeSSLObject()), "http://example.com/"
    ) == (None, None, None)


def test_tls_notes_include_reported_values_only_when_present():
    result = FetchResult(
        final_url="https://example.com/",
        status_code=200,
        redirect_chain=["https://example.com/"],
        tls_verified=True,
        tls_expires_at="2030-06-01",
        tls_issuer="Example CA",
    )
    notes = _tls_notes(result)
    joined = " ".join(notes)
    assert "certificate" in joined.lower()
    assert "2030-06-01" in joined
    assert "Example CA" in joined

    observed_none = FetchResult(
        final_url="https://example.com/",
        status_code=200,
        redirect_chain=["https://example.com/"],
    )
    assert _tls_notes(observed_none) == []


@pytest.fixture()
def scan_api_db():
    engine, TestingSession = _make_test_db()

    def _override():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override
    try:
        yield TestingSession
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_fetch_function, None)
        engine.dispose()


def test_scan_notes_report_only_observed_tls_checks(scan_api_db):
    url = "https://www.google.com/search"
    good_fetch = FetchResult(
        final_url=url,
        status_code=200,
        redirect_chain=[url],
        body="ok",
        tls_verified=True,
        tls_expires_at="2030-06-01",
        tls_issuer="Example CA",
    )
    no_tls_fetch = FetchResult(
        final_url=url,
        status_code=200,
        redirect_chain=[url],
        body="ok",
    )
    app.dependency_overrides[get_fetch_function] = lambda: (lambda value: good_fetch)
    client = TestClient(app)

    first = client.post("/api/scan", json={"type": "url", "input": url})
    assert first.status_code == 200, first.text
    first_body = first.json()
    assert first_body["risk_score"] == 0
    assert first_body["verdict"] == "safe"
    notes_text = " ".join(first_body["notes"])
    assert "certificate" in notes_text.lower()
    assert "2030-06-01" in notes_text
    assert "Example CA" in notes_text

    app.dependency_overrides[get_fetch_function] = lambda: (
        lambda value: no_tls_fetch
    )
    second = client.post("/api/scan", json={"type": "url", "input": url})
    assert second.status_code == 200, second.text
    second_notes = " ".join(second.json()["notes"])
    assert "certificate" not in second_notes.lower()
