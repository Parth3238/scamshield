"""Tests for M-4: sensitive URL components must not be stored or logged raw."""

from __future__ import annotations

import hashlib
import io
import logging
import os
import uuid

import pytest
import qrcode
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.api.routes_scan import get_fetch_function
from app.core.database import get_db
from app.core.log_scrub import scrub_for_log
from app.main import app, create_app
from app.models.db_models import Report, Scan
from app.services.redact import (
    redact_for_storage,
    sanitize_url_for_storage,
)
from app.services.safe_fetch import FetchResult


def _make_test_db():
    from tests.db_helper import make_test_engine, make_testing_session

    engine = make_test_engine()
    return engine, make_testing_session(engine)


@pytest.fixture()
def test_db():
    engine, TestingSession = _make_test_db()

    def _override():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override
    app.dependency_overrides[get_fetch_function] = lambda: _token_fetch
    try:
        yield TestingSession
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def _token_fetch(url: str) -> FetchResult:
    """Fake fetch whose redirect hops also carry sensitive URL parameters."""
    return FetchResult(
        final_url="https://evil.xyz/final?session=FINAL_SECRET#frag",
        status_code=200,
        redirect_chain=[
            url,
            "https://mid.xyz/hop?token=MID_SECRET&api_key=MID_KEY",
            "https://evil.xyz/final?session=FINAL_SECRET#frag",
        ],
        body="ok",
    )


def _make_png(payload: str) -> bytes:
    img = qrcode.make(payload)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _alembic_config(db_url: str) -> Config:
    here = os.path.dirname(__file__)
    cfg = Config(os.path.join(here, "..", "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


def test_sanitize_url_strips_userinfo_query_and_fragment():
    assert (
        sanitize_url_for_storage(
            "https://alice:hunter2@evil.xyz/login?token=TOKEN123&api_key=KEY456#frag"
        )
        == "https://evil.xyz/login"
    )
    assert sanitize_url_for_storage("example.com/path?session=abc#x") == (
        "example.com/path"
    )
    assert sanitize_url_for_storage("https://evil.xyz:8443/a?q=1") == (
        "https://evil.xyz:8443/a"
    )
    # Ordinary URLs are kept unchanged.
    assert sanitize_url_for_storage("https://example.com/kyc") == (
        "https://example.com/kyc"
    )


def test_redact_for_storage_removes_url_secrets_and_pii():
    text = (
        "Pay ram@okhdfc at https://evil.xyz/pay?token=SECRET#frag or "
        "evil.xyz/x?api_key=KEY456 and share OTP 482910"
    )
    cleaned = redact_for_storage(text)
    for secret in ("ram@okhdfc", "SECRET", "KEY456", "482910", "token=", "api_key="):
        assert secret not in cleaned
    assert "https://evil.xyz/pay" in cleaned
    assert "evil.xyz/x" in cleaned
    assert "[REDACTED]" in cleaned


def test_url_scan_storage_response_and_redirects_are_redacted(test_db):
    TestingSession = test_db
    client = TestClient(app)
    original = (
        "https://evil.xyz/login?token=QUERY_SECRET&api_key=QUERY_KEY#frag"
    )
    r = client.post("/api/scan", json={"type": "url", "input": original})
    assert r.status_code == 200, r.text
    body = r.json()
    scan_id = body["scan_id"]

    # Legitimate analysis still ran on the original URL (not the stored copy).
    codes = [f["rule_code"] for f in body["findings"]]
    assert "SUSPICIOUS_QUERY_PARAM" in codes

    expected_chain = [
        "https://evil.xyz/login",
        "https://mid.xyz/hop",
        "https://evil.xyz/final",
    ]
    assert body["redirect_chain"] == expected_chain
    for secret in ("QUERY_SECRET", "QUERY_KEY", "MID_SECRET", "MID_KEY", "FINAL_SECRET"):
        assert secret not in r.text

    db = TestingSession()
    try:
        row = db.get(Scan, scan_id)
        assert row is not None
        assert row.raw_input == "https://evil.xyz/login"
        assert row.redirect_chain == expected_chain
        assert row.input_hash == hashlib.sha256(
            row.raw_input.strip().lower().encode("utf-8")
        ).hexdigest()
        for secret in (
            "QUERY_SECRET",
            "QUERY_KEY",
            "MID_SECRET",
            "MID_KEY",
            "FINAL_SECRET",
            "token=",
            "api_key=",
            "#frag",
        ):
            assert secret not in row.raw_input
            assert all(secret not in hop for hop in row.redirect_chain)
    finally:
        db.close()

    fetched = client.get(f"/api/scan/{scan_id}")
    assert fetched.status_code == 200
    assert fetched.json()["redirect_chain"] == expected_chain
    for secret in ("QUERY_SECRET", "QUERY_KEY", "MID_SECRET", "FINAL_SECRET"):
        assert secret not in fetched.text


def test_url_scan_strips_userinfo_credentials(test_db):
    TestingSession = test_db
    client = TestClient(app)
    r = client.post(
        "/api/scan",
        json={
            "type": "url",
            "input": "https://alice:hunter2@evil.xyz/kyc?session=SESS_SECRET#x",
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["redirect_chain"][0] == "https://evil.xyz/kyc"
    assert "hunter2" not in r.text
    assert "SESS_SECRET" not in r.text

    db = TestingSession()
    try:
        row = db.get(Scan, body["scan_id"])
        assert row is not None
        assert row.raw_input == "https://evil.xyz/kyc"
        assert "hunter2" not in row.raw_input
        assert "SESS_SECRET" not in " ".join(row.redirect_chain)
    finally:
        db.close()


def test_message_scan_redacts_embedded_sensitive_url_before_saving(test_db):
    TestingSession = test_db
    client = TestClient(app)
    original = (
        "URGENT: verify your KYC at "
        "https://evil.xyz/login?token=MSG_SECRET&session=MSG_SESS#frag "
        "and share OTP 482910 now"
    )
    r = client.post("/api/scan", json={"type": "message", "input": original})
    assert r.status_code == 200, r.text
    body = r.json()
    assert "MSG_SECRET" not in r.text
    assert "MSG_SESS" not in r.text

    db = TestingSession()
    try:
        row = db.get(Scan, body["scan_id"])
        assert row is not None
        assert "https://evil.xyz/login" in row.raw_input
        for secret in ("MSG_SECRET", "MSG_SESS", "482910", "token=", "session="):
            assert secret not in row.raw_input
        assert "[REDACTED]" in row.raw_input
        assert row.input_hash == hashlib.sha256(
            row.raw_input.strip().lower().encode("utf-8")
        ).hexdigest()
    finally:
        db.close()


def test_qr_url_scan_redacts_storage_and_response(test_db):
    TestingSession = test_db
    client = TestClient(app)
    png = _make_png("https://evil.xyz/qr?token=QR_SECRET#frag")
    r = client.post(
        "/api/scan/qr", files={"file": ("qr.png", png, "image/png")}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["redirect_chain"][0] == "https://evil.xyz/qr"
    assert "QR_SECRET" not in r.text

    db = TestingSession()
    try:
        row = db.get(Scan, body["scan_id"])
        assert row is not None
        assert row.raw_input == "https://evil.xyz/qr"
        assert "QR_SECRET" not in row.raw_input
        assert "QR_SECRET" not in " ".join(row.redirect_chain)
    finally:
        db.close()


def test_report_content_redacts_urls_and_target_stays_domain_only(test_db):
    TestingSession = test_db
    client = TestClient(app)
    r = client.post(
        "/api/reports",
        json={
            "scam_type": "phishing",
            "content": (
                "Fake site https://evil.xyz/a?token=REPORT_SECRET#frag "
                "asked for my OTP 482910."
            ),
            "target": "https://report-test.xyz/login?token=TARGET_SECRET",
        },
    )
    assert r.status_code == 200, r.text
    db = TestingSession()
    try:
        row = db.get(Report, r.json()["report_id"])
        assert row is not None
        assert row.reported_value == "report-test.xyz"
        assert "TARGET_SECRET" not in (row.reported_value or "")
        assert "https://evil.xyz/a" in row.content
        for secret in ("REPORT_SECRET", "TARGET_SECRET", "482910", "token="):
            assert secret not in row.content
    finally:
        db.close()


def test_legacy_raw_scan_row_is_redacted_when_returned(test_db):
    TestingSession = test_db
    client = TestClient(app)
    scan_id = str(uuid.uuid4())
    db = TestingSession()
    try:
        db.add(
            Scan(
                id=scan_id,
                user_id=None,
                input_type="url",
                input_hash="a" * 64,
                raw_input="https://legacy.xyz/a?token=LEGACY_SECRET#x",
                risk_score=10,
                verdict="safe",
                summary="",
                redirect_chain=[
                    "https://legacy.xyz/a?token=LEGACY_SECRET#x",
                    "https://legacy.xyz/next?session=LEGACY_SESS",
                ],
                notes=[],
            )
        )
        db.commit()
    finally:
        db.close()

    r = client.get(f"/api/scan/{scan_id}")
    assert r.status_code == 200, r.text
    assert r.json()["redirect_chain"] == [
        "https://legacy.xyz/a",
        "https://legacy.xyz/next",
    ]
    assert "LEGACY_SECRET" not in r.text
    assert "LEGACY_SESS" not in r.text


def test_scrub_for_log_removes_sensitive_url_parts():
    safe = scrub_for_log(
        "fetch failed for https://alice:hunter2@evil.xyz/p?token=LOG_SECRET"
        "&api_key=LOG_KEY#frag"
    )
    assert "LOG_SECRET" not in safe
    assert "LOG_KEY" not in safe
    assert "hunter2" not in safe
    assert "token=" not in safe
    assert "https://evil.xyz/p" in safe

    bare = scrub_for_log("open evil.xyz/pay?session=BARE_SECRET and token=PLAIN_SECRET")
    assert "BARE_SECRET" not in bare
    assert "PLAIN_SECRET" not in bare
    assert "evil.xyz/pay" in bare


def test_unexpected_error_log_scrubs_sensitive_urls(caplog):
    crashing = create_app("development")

    @crashing.get("/api/boom-url")
    def boom():  # pragma: no cover - deliberate crash route
        raise RuntimeError(
            "fetch failed for https://evil.xyz/p?token=ERR_SECRET#frag"
        )

    c = TestClient(crashing, raise_server_exceptions=False)
    with caplog.at_level(logging.ERROR, logger="scamshield.error"):
        r = c.get("/api/boom-url")
    assert r.status_code == 500
    assert r.json() == {"detail": "Something went wrong"}
    logged = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "ERR_SECRET" not in logged
    assert "token=" not in logged
    assert "evil.xyz/p" in logged


def test_migration_scrubs_existing_scan_urls_and_report_content(
    tmp_path, monkeypatch
):
    db_file = tmp_path / "legacy_urls.db"
    db_url = f"sqlite:///{db_file}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    cfg = _alembic_config(db_url)
    command.upgrade(cfg, "7b3e9c2d4a61")

    url_scan_id = str(uuid.uuid4())
    message_scan_id = str(uuid.uuid4())
    report_id = str(uuid.uuid4())
    engine = create_engine(db_url)
    try:
        with Session(engine) as session:
            session.add(
                Scan(
                    id=url_scan_id,
                    user_id=None,
                    input_type="url",
                    input_hash="a" * 64,
                    raw_input=(
                        "https://legacy.xyz/kyc?token=OLD_SECRET"
                        "&session=OLD_SESS#frag"
                    ),
                    risk_score=20,
                    verdict="safe",
                    summary="",
                    redirect_chain=[
                        "https://legacy.xyz/kyc?token=OLD_SECRET",
                        "https://next.xyz/p?api_key=OLD_KEY#x",
                    ],
                    notes=[],
                )
            )
            session.add(
                Scan(
                    id=message_scan_id,
                    user_id=None,
                    input_type="message",
                    input_hash="b" * 64,
                    raw_input=(
                        "Verify at https://legacy.xyz/a?token=MSG_OLD and "
                        "share OTP [REDACTED]"
                    ),
                    risk_score=20,
                    verdict="safe",
                    summary="",
                    redirect_chain=[],
                    notes=[],
                )
            )
            session.add(
                Report(
                    id=report_id,
                    user_id=None,
                    scam_type="phishing",
                    content=(
                        "Fake link https://legacy.xyz/r?token=REPORT_OLD "
                        "asked for OTP [REDACTED]"
                    ),
                    status="pending",
                )
            )
            session.commit()

        command.upgrade(cfg, "head")

        with Session(engine) as session:
            url_row = session.get(Scan, url_scan_id)
            assert url_row is not None
            assert url_row.raw_input == "https://legacy.xyz/kyc"
            assert url_row.redirect_chain == [
                "https://legacy.xyz/kyc",
                "https://next.xyz/p",
            ]
            message_row = session.get(Scan, message_scan_id)
            assert message_row is not None
            assert message_row.raw_input == (
                "Verify at https://legacy.xyz/a and share OTP [REDACTED]"
            )
            report = session.get(Report, report_id)
            assert report is not None
            assert report.content == (
                "Fake link https://legacy.xyz/r asked for OTP [REDACTED]"
            )
    finally:
        engine.dispose()
