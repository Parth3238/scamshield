"""Auth endpoint tests: register, login, cookies, limits, history privacy."""

from __future__ import annotations

import datetime

import fakeredis
import jwt
import pytest
import redis
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from app.api.deps import require_admin
from app.api.routes_auth import (
    RATE_LIMIT_MSG,
    REGISTER_MSG,
    REGISTER_PER_HOUR,
    REGISTER_RATE_LIMIT_MSG,
    login_limiter,
    register_limiter,
)
from app.api.routes_scan import get_fetch_function
from app.core.config import SECRET_KEY
from app.core.database import get_db
from app.core.rate_limit import RateLimiter
from app.core.security import (
    TokenRevocationStore,
    TokenRevocationUnavailable,
    create_access_token,
    hash_password,
)
from app.main import app
from app.models.db_models import User

LOGIN_FAILED = {"detail": "Invalid email or password"}


def _fail_fetch(url: str):
    raise AssertionError(f"fetcher must not be called: {url}")


def _make_test_db():
    # In-memory SQLite by default; PostgreSQL when TEST_DATABASE_URL is
    # set (see tests/db_helper.py). Never point it at the app database.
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
    app.dependency_overrides[get_fetch_function] = lambda: _fail_fetch
    login_limiter.clear()
    register_limiter.clear()
    try:
        yield TestingSession
    finally:
        app.dependency_overrides.clear()
        login_limiter.clear()
        register_limiter.clear()
        engine.dispose()


def _register(client, email, password="longpassword1"):
    return client.post(
        "/api/auth/register", json={"email": email, "password": password}
    )


def _login(client, email, password="longpassword1"):
    return client.post("/api/auth/login", json={"email": email, "password": password})


def _login_as(client, email, password="longpassword1"):
    r = _login(client, email, password)
    assert r.status_code == 200, r.text
    return r.json()


def _cookie_attributes(response) -> set[str]:
    header = response.headers.get("set-cookie", "")
    assert "access_token=" in header
    return {
        part.strip().lower()
        for part in header.split(";")[1:]
        if part.strip()
    }


def test_development_http_login_cookie_is_not_secure_and_auth_works(test_db):
    client = TestClient(app, base_url="http://testserver")
    assert _register(client, "local-http@example.com").status_code == 200
    response = _login(client, "local-http@example.com")
    assert response.status_code == 200, response.text
    attributes = _cookie_attributes(response)
    assert "secure" not in attributes
    assert "httponly" in attributes
    assert "samesite=lax" in attributes
    assert client.get("/api/auth/me").status_code == 200


def test_production_login_cookie_is_secure(test_db, monkeypatch):
    from app.api import routes_auth

    monkeypatch.setattr(routes_auth, "COOKIE_SECURE", True)
    client = TestClient(app, base_url="https://testserver")
    assert _register(client, "prod-secure@example.com").status_code == 200
    response = _login(client, "prod-secure@example.com")
    assert response.status_code == 200, response.text
    attributes = _cookie_attributes(response)
    assert "secure" in attributes
    assert "httponly" in attributes
    assert "samesite=lax" in attributes
    assert client.get("/api/auth/me").status_code == 200


def test_register_then_login_then_me(test_db):
    client = TestClient(app)
    assert client.get("/api/auth/me").status_code == 401
    r = _register(client, "user1@example.com")
    assert r.status_code == 200
    assert r.json() == {"message": REGISTER_MSG}
    body = _login_as(client, "user1@example.com")
    assert body["email"] == "user1@example.com"
    assert body["role"] == "user"
    assert "access_token" in client.cookies
    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json() == body


def test_registration_allows_up_to_limit(test_db):
    client = TestClient(app, client=("198.51.100.10", 50000))
    for index in range(REGISTER_PER_HOUR):
        r = _register(client, f"allowed{index}@example.com")
        assert r.status_code == 200, r.text
        assert r.json() == {"message": REGISTER_MSG}


def test_registration_limit_exceeded_gives_429(test_db):
    client = TestClient(app, client=("198.51.100.20", 50000))
    for index in range(REGISTER_PER_HOUR):
        r = _register(client, f"limit{index}@example.com")
        assert r.status_code == 200, r.text
    r = _register(client, "blocked@example.com")
    assert r.status_code == 429
    assert r.json() == {"detail": REGISTER_RATE_LIMIT_MSG}
    retry_after = r.headers.get("retry-after")
    assert retry_after is not None and int(retry_after) > 0
    # The blocked request must not create an account.
    TestingSession = test_db
    db = TestingSession()
    try:
        row = db.query(User).filter(User.email == "blocked@example.com").first()
        assert row is None
    finally:
        db.close()


def test_registration_limit_is_per_client_ip(test_db):
    first = TestClient(app, client=("198.51.100.30", 50000))
    second = TestClient(app, client=("198.51.100.31", 50000))
    for index in range(REGISTER_PER_HOUR):
        r = _register(first, f"ip-one-{index}@example.com")
        assert r.status_code == 200, r.text
    blocked = _register(first, "ip-one-blocked@example.com")
    assert blocked.status_code == 429
    assert blocked.json() == {"detail": REGISTER_RATE_LIMIT_MSG}
    # A different client IP has its own bucket.
    r = _register(second, "ip-two-allowed@example.com")
    assert r.status_code == 200, r.text
    assert r.json() == {"message": REGISTER_MSG}


def test_registration_limit_per_client_behind_trusted_proxy(test_db, monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.0.0.10/32")
    proxy = TestClient(app, client=("10.0.0.10", 50000))
    attacker = {"X-Forwarded-For": "203.0.113.20"}
    victim = {"X-Forwarded-For": "203.0.113.21"}
    for index in range(REGISTER_PER_HOUR):
        r = proxy.post(
            "/api/auth/register",
            json={
                "email": f"proxy-attacker-{index}@example.com",
                "password": "longpassword1",
            },
            headers=attacker,
        )
        assert r.status_code == 200, r.text
    blocked = proxy.post(
        "/api/auth/register",
        json={
            "email": "proxy-attacker-blocked@example.com",
            "password": "longpassword1",
        },
        headers=attacker,
    )
    assert blocked.status_code == 429
    assert blocked.json() == {"detail": REGISTER_RATE_LIMIT_MSG}
    # The victim's forwarded IP is not locked out by the attacker.
    r = proxy.post(
        "/api/auth/register",
        json={"email": "proxy-victim@example.com", "password": "longpassword1"},
        headers=victim,
    )
    assert r.status_code == 200, r.text
    assert r.json() == {"message": REGISTER_MSG}


def test_spoofed_registration_xff_from_untrusted_peer_is_ignored(test_db):
    client = TestClient(app, client=("198.51.100.40", 50000))
    for index in range(REGISTER_PER_HOUR):
        r = client.post(
            "/api/auth/register",
            json={
                "email": f"spoofed-{index}@example.com",
                "password": "longpassword1",
            },
            headers={"X-Forwarded-For": f"203.0.113.{index + 1}"},
        )
        assert r.status_code == 200, r.text
    r = client.post(
        "/api/auth/register",
        json={"email": "spoofed-blocked@example.com", "password": "longpassword1"},
        headers={"X-Forwarded-For": "203.0.113.99"},
    )
    assert r.status_code == 429
    assert r.json() == {"detail": REGISTER_RATE_LIMIT_MSG}
    assert "retry-after" in {k.lower() for k in r.headers}


def test_wrong_password_and_unknown_email_identical_401(test_db):
    client = TestClient(app)
    _register(client, "user2@example.com")
    r1 = _login(client, "user2@example.com", "wrongpassword1")
    r2 = _login(client, "nobody@example.com", "wrongpassword1")
    assert r1.status_code == r2.status_code == 401
    assert r1.json() == r2.json() == LOGIN_FAILED


def test_duplicate_registration_same_generic_response(test_db):
    TestingSession = test_db
    client = TestClient(app)
    first = _register(client, "dupe@example.com")
    second = _register(client, "dupe@example.com")
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json() == {"message": REGISTER_MSG}
    db = TestingSession()
    try:
        count = db.query(User).filter(User.email == "dupe@example.com").count()
        assert count == 1
    finally:
        db.close()


def test_short_password_gives_422(test_db):
    client = TestClient(app)
    r = _register(client, "short@example.com", "short123")
    assert r.status_code == 422


def test_register_never_creates_admin(test_db):
    client = TestClient(app)
    r = client.post(
        "/api/auth/register",
        json={
            "email": "wannabe@example.com",
            "password": "longpassword1",
            "role": "admin",
        },
    )
    assert r.status_code == 200
    body = _login_as(client, "wannabe@example.com")
    assert body["role"] == "user"


def test_email_stored_lowercase(test_db):
    client = TestClient(app)
    _register(client, "MixedCase@Example.COM")
    body = _login_as(client, "mixedcase@example.com")
    assert body["email"] == "mixedcase@example.com"


def test_tampered_token_rejected(test_db):
    client = TestClient(app)
    _register(client, "tamp@example.com")
    _login_as(client, "tamp@example.com")
    token = client.cookies["access_token"]
    client.cookies.set("access_token", token + "tampered")
    assert client.get("/api/auth/me").status_code == 401
    fresh = TestClient(app)
    fresh.cookies.set("access_token", "not-a-token")
    assert fresh.get("/api/auth/me").status_code == 401


def test_expired_token_rejected(test_db):
    client = TestClient(app)
    _register(client, "old@example.com")
    body = _login_as(client, "old@example.com")
    expired = create_access_token(body["id"], minutes=-1)
    fresh = TestClient(app)
    fresh.cookies.set("access_token", expired)
    assert fresh.get("/api/auth/me").status_code == 401


def test_logout_clears_cookie(test_db):
    client = TestClient(app)
    _register(client, "bye@example.com")
    _login_as(client, "bye@example.com")
    token = client.cookies["access_token"]
    assert client.get("/api/auth/me").status_code == 200
    r = client.post("/api/auth/logout")
    assert r.status_code == 200
    assert "max-age=0" in r.headers["set-cookie"].lower()
    assert client.get("/api/auth/me").status_code == 401
    replay = TestClient(app)
    replay.cookies.set("access_token", token)
    assert replay.get("/api/auth/me").status_code == 401


def test_logout_is_idempotent_for_an_already_revoked_token(test_db):
    client = TestClient(app)
    _register(client, "repeat-logout@example.com")
    _login_as(client, "repeat-logout@example.com")
    token = client.cookies["access_token"]
    assert client.post("/api/auth/logout").status_code == 200

    replay = TestClient(app)
    replay.cookies.set("access_token", token)
    response = replay.post("/api/auth/logout")
    assert response.status_code == 200
    assert "max-age=0" in response.headers["set-cookie"].lower()
    assert replay.get("/api/auth/me").status_code == 401


def test_logout_with_missing_or_malformed_token_is_safe(test_db):
    client = TestClient(app)
    missing = client.post("/api/auth/logout")
    assert missing.status_code == 200

    client.cookies.set("access_token", "not-a-jwt")
    malformed = client.post("/api/auth/logout")
    assert malformed.status_code == 200
    assert "max-age=0" in malformed.headers["set-cookie"].lower()
    assert client.get("/api/auth/me").status_code == 401


def test_logout_with_expired_token_is_safe(test_db):
    client = TestClient(app)
    client.cookies.set("access_token", create_access_token("expired-user", minutes=-1))

    response = client.post("/api/auth/logout")

    assert response.status_code == 200
    assert "max-age=0" in response.headers["set-cookie"].lower()


def test_legacy_token_without_jti_can_be_revoked(test_db):
    client = TestClient(app)
    _register(client, "legacy-token@example.com")
    body = _login_as(client, "legacy-token@example.com")
    now = datetime.datetime.now(datetime.timezone.utc)
    legacy_token = jwt.encode(
        {
            "sub": body["id"],
            "iat": int(now.timestamp()),
            "exp": int((now + datetime.timedelta(minutes=5)).timestamp()),
        },
        SECRET_KEY,
        algorithm="HS256",
    )
    client.cookies.set("access_token", legacy_token)
    assert client.get("/api/auth/me").status_code == 200

    assert client.post("/api/auth/logout").status_code == 200
    replay = TestClient(app)
    replay.cookies.set("access_token", legacy_token)
    assert replay.get("/api/auth/me").status_code == 401


def test_revocation_store_hashes_tokens_and_sets_redis_expiry():
    now = 1_000.0
    client = fakeredis.FakeStrictRedis(decode_responses=True)
    store = TokenRevocationStore(client=client, clock=lambda: now)
    token = "signed.jwt.value"

    store.revoke(token, expires_at=1_060.0)

    keys = client.keys("*")
    assert keys == [TokenRevocationStore._redis_key(token)]
    assert token not in keys[0]
    assert client.get(keys[0]) == "1"
    assert 0 < client.pttl(keys[0]) <= 60_000
    assert store.is_revoked(token)


def test_memory_revocation_expires_with_token():
    now = [1_000.0]
    store = TokenRevocationStore(clock=lambda: now[0])
    store.revoke("signed.jwt.value", expires_at=1_060.0)
    assert store.is_revoked("signed.jwt.value")

    now[0] = 1_060.0
    assert not store.is_revoked("signed.jwt.value")


def test_revocation_store_fails_closed_when_redis_is_unavailable():
    class BrokenRedis:
        def exists(self, *_args, **_kwargs):
            raise redis.exceptions.ConnectionError("redis is down")

        def set(self, *_args, **_kwargs):
            raise redis.exceptions.ConnectionError("redis is down")

    store = TokenRevocationStore(client=BrokenRedis())
    with pytest.raises(TokenRevocationUnavailable):
        store.is_revoked("signed.jwt.value")
    with pytest.raises(TokenRevocationUnavailable):
        store.revoke("signed.jwt.value", expires_at=4_000_000_000)


def test_production_revocation_requires_redis(monkeypatch):
    from app.core import security

    monkeypatch.delenv("REDIS_URL", raising=False)
    monkeypatch.setattr(security, "ENVIRONMENT", "production")

    with pytest.raises(TokenRevocationUnavailable):
        security.is_access_token_revoked("signed.jwt.value")


def test_authenticated_api_fails_closed_when_revocation_store_is_unavailable(
    test_db, monkeypatch
):
    from app.api import deps

    client = TestClient(app)
    _register(client, "revocation-check-unavailable@example.com")
    _login_as(client, "revocation-check-unavailable@example.com")

    def unavailable(_token):
        raise TokenRevocationUnavailable("unavailable")

    monkeypatch.setattr(deps, "is_access_token_revoked", unavailable)
    response = client.get("/api/auth/me")
    assert response.status_code == 503
    assert response.json() == {"detail": "Authentication temporarily unavailable"}


def test_logout_does_not_claim_success_when_revocation_storage_is_unavailable(
    test_db, monkeypatch
):
    from app.api import routes_auth

    client = TestClient(app)
    _register(client, "revocation-write-unavailable@example.com")
    _login_as(client, "revocation-write-unavailable@example.com")
    token = client.cookies["access_token"]

    def unavailable(_token, _expires_at):
        raise TokenRevocationUnavailable("unavailable")

    monkeypatch.setattr(routes_auth, "revoke_access_token", unavailable)
    response = client.post("/api/auth/logout")
    assert response.status_code == 503
    assert "max-age=0" not in response.headers.get("set-cookie", "").lower()
    assert client.cookies["access_token"] == token


def test_sixth_failed_login_gives_429(test_db):
    client = TestClient(app)
    _register(client, "locked@example.com")
    for _ in range(5):
        r = _login(client, "locked@example.com", "wrongpassword1")
        assert r.status_code == 401
    r = _login(client, "locked@example.com", "wrongpassword1")
    assert r.status_code == 429
    assert "retry-after" in {k.lower() for k in r.headers}


def test_login_limit_per_client_behind_trusted_proxy(test_db, monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.0.0.10/32")
    proxy = TestClient(app, client=("10.0.0.10", 50000))
    _register(proxy, "proxied@example.com")
    attacker = {"X-Forwarded-For": "203.0.113.20"}
    victim = {"X-Forwarded-For": "203.0.113.21"}
    for _ in range(5):
        r = proxy.post(
            "/api/auth/login",
            json={"email": "proxied@example.com", "password": "wrongpassword1"},
            headers=attacker,
        )
        assert r.status_code == 401
    r = proxy.post(
        "/api/auth/login",
        json={"email": "proxied@example.com", "password": "wrongpassword1"},
        headers=attacker,
    )
    assert r.status_code == 429
    # The victim's separate client IP is not locked out by the attacker.
    r = proxy.post(
        "/api/auth/login",
        json={"email": "proxied@example.com", "password": "longpassword1"},
        headers=victim,
    )
    assert r.status_code == 200, r.text


def test_spoofed_login_xff_from_untrusted_peer_is_ignored(test_db):
    client = TestClient(app)
    _register(client, "spoofed@example.com")
    for index in range(5):
        r = client.post(
            "/api/auth/login",
            json={"email": "spoofed@example.com", "password": "wrongpassword1"},
            headers={"X-Forwarded-For": f"203.0.113.{index + 1}"},
        )
        assert r.status_code == 401
    r = client.post(
        "/api/auth/login",
        json={"email": "spoofed@example.com", "password": "wrongpassword1"},
        headers={"X-Forwarded-For": "203.0.113.99"},
    )
    assert r.status_code == 429


def test_failed_logins_across_different_emails_share_ip_limit(test_db):
    client = TestClient(app, client=("198.51.100.50", 50000))
    for index in range(5):
        r = _login(client, f"victim{index}@example.com", "wrongpassword1")
        assert r.status_code == 401
    r = _login(client, "another-victim@example.com", "wrongpassword1")
    assert r.status_code == 429
    assert r.json() == {"detail": RATE_LIMIT_MSG}
    assert int(r.headers["retry-after"]) > 0
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Request-ID"]


def test_login_limit_ignores_email_casing_and_whitespace_variations(test_db):
    client = TestClient(app, client=("198.51.100.51", 50000))
    _register(client, "casetest@example.com")
    variants = [
        "CaseTest@Example.com",
        "  casetest@example.com  ",
        "CASETEST@EXAMPLE.COM",
        "\tCaseTest@EXAMPLE.com\t",
        "casetest@Example.Com",
    ]
    for email in variants:
        r = _login(client, email, "wrongpassword1")
        assert r.status_code == 401
    r = _login(client, "  CASEtest@example.COM  ", "longpassword1")
    assert r.status_code == 429
    assert r.json() == {"detail": RATE_LIMIT_MSG}


def test_login_with_casing_and_whitespace_still_works(test_db):
    client = TestClient(app, client=("198.51.100.52", 50000))
    _register(client, "norm@example.com")
    r = _login(client, "  NoRm@Example.COM  ", "longpassword1")
    assert r.status_code == 200, r.text
    assert r.json()["email"] == "norm@example.com"


def test_malformed_login_attempts_share_ip_limit(test_db):
    client = TestClient(app, client=("198.51.100.53", 50000))
    bad_payloads = [
        {"email": "not-an-email", "password": "wrongpassword1"},
        {"email": "valid@example.com", "password": ""},
        {"email": "valid@example.com"},
        {"password": "wrongpassword1"},
        {"email": "x" * 400, "password": "wrongpassword1"},
    ]
    for payload in bad_payloads:
        r = client.post("/api/auth/login", json=payload)
        assert r.status_code == 422
    r = _login(client, "valid@example.com", "wrongpassword1")
    assert r.status_code == 429
    assert r.json() == {"detail": RATE_LIMIT_MSG}
    # Once blocked, malformed payloads get the throttle response too.
    r = client.post(
        "/api/auth/login",
        json={"email": "not-an-email", "password": "wrongpassword1"},
    )
    assert r.status_code == 429


def test_malformed_json_login_attempts_share_ip_limit(test_db):
    client = TestClient(app, client=("198.51.100.54", 50000))
    for _ in range(5):
        r = client.post(
            "/api/auth/login",
            content=b"{not valid json",
            headers={"Content-Type": "application/json"},
        )
        assert r.status_code == 422
    r = _login(client, "valid@example.com", "wrongpassword1")
    assert r.status_code == 429


def test_login_limit_covers_alternate_trailing_slash_paths(test_db):
    client = TestClient(app, client=("198.51.100.55", 50000))
    for _ in range(5):
        r = client.post(
            "/api/auth/login/",
            json={"email": "nosuch@example.com", "password": "wrongpassword1"},
        )
        assert r.status_code == 401
    r = client.post(
        "/api/auth/login",
        json={"email": "nosuch@example.com", "password": "wrongpassword1"},
    )
    assert r.status_code == 429

    no_redirect = TestClient(
        app, client=("198.51.100.55", 50000), follow_redirects=False
    )
    for path in [
        "/api/auth/login/",
        "/api/auth/login//",
        "/api/auth/%6cogin",
    ]:
        r = no_redirect.post(
            path,
            json={"email": "nosuch@example.com", "password": "wrongpassword1"},
        )
        assert r.status_code == 429, (path, r.status_code, r.text)


def test_login_limit_is_isolated_per_client_ip(test_db):
    first = TestClient(app, client=("198.51.100.60", 50000))
    second = TestClient(app, client=("198.51.100.61", 50000))
    _register(second, "isolated@example.com")
    for index in range(5):
        r = _login(first, f"different{index}@example.com", "wrongpassword1")
        assert r.status_code == 401
    assert (
        _login(first, "different0@example.com", "wrongpassword1").status_code
        == 429
    )
    r = _login(second, "isolated@example.com", "longpassword1")
    assert r.status_code == 200, r.text


def test_login_limit_across_forwarded_ips_behind_trusted_proxy(
    test_db, monkeypatch
):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.0.0.10/32")
    proxy = TestClient(app, client=("10.0.0.10", 50000))
    attacker = {"X-Forwarded-For": "203.0.113.30"}
    victim = {"X-Forwarded-For": "203.0.113.31"}
    for index in range(5):
        r = proxy.post(
            "/api/auth/login",
            json={
                "email": f"proxy-victim-{index}@example.com",
                "password": "wrongpassword1",
            },
            headers=attacker,
        )
        assert r.status_code == 401
    r = proxy.post(
        "/api/auth/login",
        json={"email": "proxy-other@example.com", "password": "wrongpassword1"},
        headers=attacker,
    )
    assert r.status_code == 429
    # The victim's forwarded IP has its own bucket.
    r = proxy.post(
        "/api/auth/login",
        json={"email": "proxy-other@example.com", "password": "wrongpassword1"},
        headers=victim,
    )
    assert r.status_code == 401


def test_successful_login_does_not_reset_ip_wide_failures(test_db):
    client = TestClient(app, client=("198.51.100.70", 50000))
    _register(client, "own@example.com")
    for index in range(4):
        r = _login(client, f"victim{index}@example.com", "wrongpassword1")
        assert r.status_code == 401
    # Attacker's own valid account logs in, but must not clear IP failures.
    r = _login(client, "own@example.com", "longpassword1")
    assert r.status_code == 200, r.text
    r = _login(client, "victim4@example.com", "wrongpassword1")
    assert r.status_code == 401
    r = _login(client, "victim5@example.com", "wrongpassword1")
    assert r.status_code == 429


def test_rate_limiter_window_with_fake_clock():
    now = [1000.0]
    limiter = RateLimiter(
        max_attempts=2, window_seconds=60, clock=lambda: now[0]
    )
    limiter.record_failure("k")
    limiter.record_failure("k")
    blocked, retry = limiter.is_blocked("k")
    assert blocked and retry > 0
    now[0] += 61  # move past the window: no real waiting needed
    blocked, _ = limiter.is_blocked("k")
    assert not blocked
    limiter.record_failure("k")
    limiter.reset("k")
    blocked, _ = limiter.is_blocked("k")
    assert not blocked


def _scan(client, text):
    r = client.post("/api/scan", json={"type": "message", "input": text})
    assert r.status_code == 200, r.text
    return r.json()["scan_id"]


def test_user_sees_only_own_history(test_db):
    alice = TestClient(app)
    bob = TestClient(app)
    _register(alice, "alice@example.com")
    _register(bob, "bob@example.com")
    _login_as(alice, "alice@example.com")
    _login_as(bob, "bob@example.com")
    a1 = _scan(alice, "Alice dinner at 8?")
    a2 = _scan(alice, "Alice meeting at 3pm tomorrow.")
    _scan(bob, "Bob dinner at 9?")

    r = alice.get("/api/scans")
    assert r.status_code == 200
    ids = [row["id"] for row in r.json()]
    assert set(ids) == {a1, a2}
    # Newest first.
    assert ids[0] == a2
    for row in r.json():
        assert set(row.keys()) == {
            "id",
            "type",
            "risk_score",
            "verdict",
            "created_at",
        }

    r = bob.get("/api/scans")
    assert r.status_code == 200
    assert len(r.json()) == 1

    # Pagination: limit 1 gives the newest only.
    r = alice.get("/api/scans", params={"limit": 1})
    assert [row["id"] for row in r.json()] == [a2]
    # Too-large limit is rejected.
    assert alice.get("/api/scans", params={"limit": 51}).status_code == 422


def test_user_cannot_read_other_users_scan(test_db):
    alice = TestClient(app)
    bob = TestClient(app)
    _register(alice, "a2@example.com")
    _register(bob, "b2@example.com")
    _login_as(alice, "a2@example.com")
    _login_as(bob, "b2@example.com")
    scan_id = _scan(alice, "Alice private note here.")

    assert alice.get(f"/api/scan/{scan_id}").status_code == 200
    r = bob.get(f"/api/scan/{scan_id}")
    assert r.status_code == 404
    assert r.json() == {"detail": "Scan not found"}
    anon = TestClient(app)
    assert anon.get(f"/api/scan/{scan_id}").status_code == 404


def test_anonymous_scans_still_work(test_db):
    client = TestClient(app)
    scan_id = _scan(client, "Hi, dinner at 8?")
    r = client.get(f"/api/scan/{scan_id}")
    assert r.status_code == 200
    assert r.json()["scan_id"] == scan_id
    # History needs a login.
    assert client.get("/api/scans").status_code == 401


def test_require_admin_forbids_normal_user(test_db):
    TestingSession = test_db

    probe = FastAPI()

    @probe.get("/admin-only")
    def _admin_only(user: User = Depends(require_admin)):
        return {"ok": True, "email": user.email}

    def _override():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    probe.dependency_overrides[get_db] = _override

    client = TestClient(app)
    _register(client, "normal@example.com")
    _login_as(client, "normal@example.com")
    token = client.cookies["access_token"]

    db = TestingSession()
    try:
        db.add(
            User(
                email="boss@example.com",
                password_hash=hash_password("adminpassword1"),
                role="admin",
                is_active=True,
            )
        )
        db.commit()
    finally:
        db.close()
    admin_client = TestClient(app)
    _login_as(admin_client, "boss@example.com", "adminpassword1")
    admin_token = admin_client.cookies["access_token"]

    user_probe = TestClient(probe)
    user_probe.cookies.set("access_token", token)
    r = user_probe.get("/admin-only")
    assert r.status_code == 403

    admin_probe = TestClient(probe)
    admin_probe.cookies.set("access_token", admin_token)
    r = admin_probe.get("/admin-only")
    assert r.status_code == 200
    assert r.json() == {"ok": True, "email": "boss@example.com"}

    anon_probe = TestClient(probe)
    assert anon_probe.get("/admin-only").status_code == 401
