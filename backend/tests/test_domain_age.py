"""Domain age (RDAP) tests: lookup, cache, analyzer rules, endpoints.

No real internet: RDAP uses httpx.MockTransport, age lookups use dependency
overrides, and cache expiry uses explicit fake datetimes.
"""

from __future__ import annotations

import datetime
import socket

import httpx
import pytest
from fastapi.testclient import TestClient

import app.services.domain_age as domain_age_module
from app.api.routes_scan import get_age_lookup, get_fetch_function
from app.core.database import get_db
from app.main import app
from app.models.db_models import DomainAgeCache
from app.services.domain_age import get_domain_age_cached, get_domain_age_days
from app.services.safe_fetch import FetchResult
from app.services.url_analyzer import analyze_url, check_domain_age

UTC = datetime.timezone.utc
PUBLIC_IP = "93.184.216.34"
PUBLIC_IP_2 = "93.184.216.35"
PUBLIC_IP_3 = "93.184.216.36"


def _now() -> datetime.datetime:
    return datetime.datetime.now(UTC)


@pytest.fixture(autouse=True)
def _fake_public_dns(monkeypatch):
    """Keep existing tests offline: rdap.org resolves to a public IP."""
    monkeypatch.setattr(
        domain_age_module, "default_resolver", lambda host: [PUBLIC_IP]
    )


def _registration_response(days_ago=12):
    created = (_now() - datetime.timedelta(days=days_ago)).isoformat()
    return httpx.Response(
        200,
        json={"events": [{"eventAction": "registration", "eventDate": created}]},
    )


def _resolver(answers, calls=None):
    def resolve(host):
        if calls is not None:
            calls.append(host)
        if host not in answers:
            return []
        value = answers[host]
        return list(value)

    return resolve


def _rdap_transport(days_ago=None, status=200, raw=None, calls=None):
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(str(request.url))
        assert request.url.scheme == "https", request.url
        assert request.headers.get("host") == "rdap.org", request.headers
        if status != 200:
            return httpx.Response(status, text="nope")
        if raw is not None:
            return httpx.Response(200, content=raw)
        created = (_now() - datetime.timedelta(days=days_ago)).isoformat()
        return httpx.Response(
            200,
            json={"events": [{"eventAction": "registration", "eventDate": created}]},
        )

    return httpx.MockTransport(handler)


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

    def _ok_fetch(url: str) -> FetchResult:
        return FetchResult(
            final_url=url, status_code=200, redirect_chain=[url], body="ok"
        )

    app.dependency_overrides[get_db] = _override
    app.dependency_overrides[get_fetch_function] = lambda: _ok_fetch
    try:
        yield TestingSession
    finally:
        app.dependency_overrides.clear()
        engine.dispose()

# --- Analyzer rules (offline) ---


def test_very_new_domain_gets_domain_very_new():
    findings = analyze_url("https://example.xyz/info", age_days=12)
    codes = {f.rule_code: f for f in findings}
    assert "DOMAIN_VERY_NEW" in codes
    assert codes["DOMAIN_VERY_NEW"].severity == 30
    assert "12 days ago" in codes["DOMAIN_VERY_NEW"].explanation


def test_60_day_domain_gets_domain_new():
    findings = analyze_url("https://example.xyz/info", age_days=60)
    codes = {f.rule_code: f for f in findings}
    assert "DOMAIN_NEW" in codes
    assert codes["DOMAIN_NEW"].severity == 15
    assert "DOMAIN_VERY_NEW" not in codes


def test_five_year_domain_gets_nothing():
    assert check_domain_age(1825) is None
    assert check_domain_age(None) is None
    findings = analyze_url("https://example.xyz/info", age_days=1825)
    assert "DOMAIN_VERY_NEW" not in {f.rule_code for f in findings}
    assert "DOMAIN_NEW" not in {f.rule_code for f in findings}


def test_age_boundary_30_and_90():
    assert check_domain_age(29) is not None
    assert check_domain_age(29).rule_code == "DOMAIN_VERY_NEW"  # type: ignore[union-attr]
    assert check_domain_age(30).rule_code == "DOMAIN_NEW"  # type: ignore[union-attr]
    assert check_domain_age(89).rule_code == "DOMAIN_NEW"  # type: ignore[union-attr]
    assert check_domain_age(90) is None

# --- RDAP lookup ---


def test_rdap_returns_age_in_days():
    transport = _rdap_transport(days_ago=12)
    age = get_domain_age_days("example.xyz", transport=transport)
    assert age is not None
    assert 11 <= age <= 13


def test_malformed_domain_returns_none_without_network():
    calls: list[str] = []
    transport = _rdap_transport(days_ago=12, calls=calls)
    for bad in ["", "not a domain!", "http://evil.com/x", "a" * 300, "EVIL.COM", "a/b"]:
        assert get_domain_age_days(bad, transport=transport) is None
    assert calls == []


def test_rdap_failures_return_none_without_raising():
    assert get_domain_age_days("example.xyz", transport=_rdap_transport(status=404)) is None
    assert get_domain_age_days("example.xyz", transport=_rdap_transport(raw=b"not json")) is None
    assert (
        get_domain_age_days(
            "example.xyz",
            transport=_rdap_transport(raw=b'{"events": []}'),
        )
        is None
    )
    assert (
        get_domain_age_days(
            "example.xyz",
            transport=_rdap_transport(raw=b'{"events": [{"eventAction": "registration"}]}'),
        )
        is None
    )

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    assert get_domain_age_days("example.xyz", transport=httpx.MockTransport(boom)) is None


def test_rdap_follows_at_most_two_https_redirects():
    hops = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        hops["n"] += 1
        if hops["n"] <= 2:
            return httpx.Response(
                302, headers={"location": "https://rdap.org/domain/example.xyz"}
            )
        created = (_now() - datetime.timedelta(days=12)).isoformat()
        return httpx.Response(
            200,
            json={"events": [{"eventAction": "registration", "eventDate": created}]},
        )

    age = get_domain_age_days("example.xyz", transport=httpx.MockTransport(handler))
    assert age is not None and 11 <= age <= 13
    assert hops["n"] == 3


def test_rdap_redirect_to_http_is_rejected():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://rdap.org/domain/x"})

    assert (
        get_domain_age_days("example.xyz", transport=httpx.MockTransport(handler))
        is None
    )


def test_rdap_oversize_body_returns_none():
    big = b"x" * (200 * 1024 + 16)
    assert (
        get_domain_age_days("example.xyz", transport=_rdap_transport(raw=big)) is None
    )


# --- RDAP redirect SSRF protections ---


def test_rdap_public_redirect_to_other_host_is_validated_and_pinned():
    seen: list[tuple[str, str | None, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.headers.get("host")
        seen.append((str(request.url), host, request.extensions.get("sni_hostname")))
        if host == "rdap.org":
            return httpx.Response(
                302,
                headers={"location": "https://registry.example/domain/example.xyz"},
            )
        assert host == "registry.example"
        return _registration_response(12)

    resolver = _resolver(
        {"rdap.org": [PUBLIC_IP], "registry.example": [PUBLIC_IP_2]}
    )
    age = get_domain_age_days(
        "example.xyz",
        transport=httpx.MockTransport(handler),
        resolver=resolver,
    )
    assert age is not None and 11 <= age <= 13
    assert seen == [
        (
            f"https://{PUBLIC_IP}/domain/example.xyz",
            "rdap.org",
            "rdap.org",
        ),
        (
            f"https://{PUBLIC_IP_2}/domain/example.xyz",
            "registry.example",
            "registry.example",
        ),
    ]


@pytest.mark.parametrize(
    "location,expected_path",
    [
        (
            "/domain/example.xyz/redirected",
            "/domain/example.xyz/redirected",
        ),
        ("//rdap.org/domain/example.xyz/alt", "/domain/example.xyz/alt"),
    ],
)
def test_rdap_relative_public_redirect_revalidates_each_hop(
    location, expected_path
):
    calls: list[str] = []
    requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request.url.path)
        if len(requests) == 1:
            return httpx.Response(302, headers={"location": location})
        return _registration_response(12)

    resolver = _resolver({"rdap.org": [PUBLIC_IP]}, calls)
    age = get_domain_age_days(
        "example.xyz",
        transport=httpx.MockTransport(handler),
        resolver=resolver,
    )
    assert age is not None and 11 <= age <= 13
    assert calls == ["rdap.org", "rdap.org"]
    assert requests == ["/domain/example.xyz", expected_path]


@pytest.mark.parametrize(
    "location",
    [
        "https://127.0.0.1/x",
        "https://127.1/x",
        "https://2130706433/x",
        "https://0x7f000001/x",
        "https://0.0.0.0/x",
        "https://10.0.0.1/x",
        "https://172.16.0.1/x",
        "https://192.168.1.1/x",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1/x",
        "https://198.18.0.1/x",
        "https://192.0.2.1/x",
        "https://[::1]/x",
        "https://[fc00::1]/x",
        "https://[fe80::1]/x",
        "https://[::ffff:127.0.0.1]/x",
        "https://[2001:db8::1]/x",
        "//127.0.0.1/x",
        "https://public.example@127.0.0.1/x",
        "https://127.0.0.1#@public.example/x",
        "https://127%2e0%2e0%2e1/x",
    ],
)
def test_rdap_redirect_to_private_or_reserved_ip_is_blocked(location):
    requests: list[str] = []
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(302, headers={"location": location})

    resolver = _resolver({"rdap.org": [PUBLIC_IP]}, calls)
    assert (
        get_domain_age_days(
            "example.xyz",
            transport=httpx.MockTransport(handler),
            resolver=resolver,
        )
        is None
    )
    assert requests == [f"https://{PUBLIC_IP}/domain/example.xyz"]
    assert calls == ["rdap.org"]


@pytest.mark.parametrize(
    "location",
    [
        "https://public.example:8443/x",
        "https://public.example:80/x",
        "http://public.example/x",
        "ftp://public.example/x",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/plain,hello",
    ],
)
def test_rdap_redirect_to_disallowed_scheme_or_port_is_blocked(location):
    requests: list[str] = []
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(302, headers={"location": location})

    resolver = _resolver(
        {"rdap.org": [PUBLIC_IP], "public.example": [PUBLIC_IP_2]}, calls
    )
    assert (
        get_domain_age_days(
            "example.xyz",
            transport=httpx.MockTransport(handler),
            resolver=resolver,
        )
        is None
    )
    assert len(requests) == 1
    assert calls == ["rdap.org"]


@pytest.mark.parametrize(
    "location,answers",
    [
        ("https://localhost/x", {"localhost": [PUBLIC_IP]}),
        ("https://localhost/x", {"localhost": ["127.0.0.1"]}),
        ("https://sub.localhost/x", {"sub.localhost": [PUBLIC_IP]}),
        ("https://printer.local/x", {"printer.local": [PUBLIC_IP]}),
        (
            "https://metadata.google.internal/x",
            {"metadata.google.internal": [PUBLIC_IP]},
        ),
        ("https://intranet/x", {"intranet": [PUBLIC_IP]}),
        ("https://internal.example/x", {"internal.example": ["10.0.0.1"]}),
        ("https://internal.example/x", {"internal.example": ["127.0.0.1"]}),
        ("https://internal.example/x", {"internal.example": ["169.254.169.254"]}),
        (
            "https://rebind.example/x",
            {"rebind.example": [PUBLIC_IP, "127.0.0.1"]},
        ),
        (
            "https://rebind.example/x",
            {"rebind.example": ["127.0.0.1", PUBLIC_IP]},
        ),
        ("https://v6.example/x", {"v6.example": ["::1"]}),
        (
            "https://mixed-v6.example/x",
            {
                "mixed-v6.example": [
                    "2606:2800:220:1:248:1893:25c8:1946",
                    "fe80::1",
                ]
            },
        ),
        ("https://empty.example/x", {"empty.example": []}),
        ("https://badip.example/x", {"badip.example": ["not-an-ip"]}),
    ],
)
def test_rdap_redirect_hostname_resolution_is_validated(location, answers):
    requests: list[str] = []
    mapping = {"rdap.org": [PUBLIC_IP], **answers}

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(302, headers={"location": location})

    assert (
        get_domain_age_days(
            "example.xyz",
            transport=httpx.MockTransport(handler),
            resolver=_resolver(mapping),
        )
        is None
    )
    assert requests == [f"https://{PUBLIC_IP}/domain/example.xyz"]


def test_rdap_redirect_hostname_resolution_error_is_blocked():
    requests: list[str] = []

    def resolver(host: str) -> list[str]:
        if host == "rdap.org":
            return [PUBLIC_IP]
        raise socket.gaierror("dns failure")

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(
            302, headers={"location": "https://lookup-fails.example/x"}
        )

    assert (
        get_domain_age_days(
            "example.xyz",
            transport=httpx.MockTransport(handler),
            resolver=resolver,
        )
        is None
    )
    assert len(requests) == 1


def test_rdap_initial_host_resolving_private_is_blocked():
    requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return _registration_response(12)

    assert (
        get_domain_age_days(
            "example.xyz",
            transport=httpx.MockTransport(handler),
            resolver=lambda host: ["127.0.0.1"],
        )
        is None
    )
    assert requests == []


def test_rdap_dns_resolver_failure_fails_closed():
    def resolver(host: str) -> list[str]:
        raise socket.gaierror("dns down")

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("must not connect when resolution fails")

    assert (
        get_domain_age_days(
            "example.xyz",
            transport=httpx.MockTransport(handler),
            resolver=resolver,
        )
        is None
    )


@pytest.mark.parametrize(
    "location",
    [
        "",
        "   ",
        "https://",
        "://missing-scheme",
        "not a url",
        "https://[::1",
        "https://public.example\\@127.0.0.1/x",
        "\\\\127.0.0.1/x",
        "https://public.example:bad/x",
        "https://user@:443/x",
    ],
)
def test_rdap_redirect_malformed_location_is_rejected(location):
    requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(302, headers={"location": location})

    resolver = _resolver(
        {"rdap.org": [PUBLIC_IP], "public.example": [PUBLIC_IP_2]}
    )
    assert (
        get_domain_age_days(
            "example.xyz",
            transport=httpx.MockTransport(handler),
            resolver=resolver,
        )
        is None
    )
    assert len(requests) == 1


def test_rdap_redirect_missing_location_is_rejected():
    requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(302)

    assert (
        get_domain_age_days(
            "example.xyz",
            transport=httpx.MockTransport(handler),
            resolver=_resolver({"rdap.org": [PUBLIC_IP]}),
        )
        is None
    )
    assert len(requests) == 1


def test_rdap_redirect_overlong_location_is_rejected():
    requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(
            302,
            headers={"location": "https://public.example/" + ("a" * 3000)},
        )

    resolver = _resolver(
        {"rdap.org": [PUBLIC_IP], "public.example": [PUBLIC_IP_2]}
    )
    assert (
        get_domain_age_days(
            "example.xyz",
            transport=httpx.MockTransport(handler),
            resolver=resolver,
        )
        is None
    )
    assert len(requests) == 1


def test_rdap_public_redirect_chain_revalidates_each_hop():
    calls: list[str] = []
    seen: list[tuple[str, str | None, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.headers.get("host")
        seen.append((str(request.url), host, request.extensions.get("sni_hostname")))
        if host == "rdap.org":
            return httpx.Response(
                302, headers={"location": "https://hop1.example/step1"}
            )
        if host == "hop1.example":
            return httpx.Response(
                302, headers={"location": "https://hop2.example/final"}
            )
        assert host == "hop2.example"
        return _registration_response(12)

    mapping = {
        "rdap.org": [PUBLIC_IP],
        "hop1.example": [PUBLIC_IP_2],
        "hop2.example": [PUBLIC_IP_3],
    }
    age = get_domain_age_days(
        "example.xyz",
        transport=httpx.MockTransport(handler),
        resolver=_resolver(mapping, calls),
    )
    assert age is not None and 11 <= age <= 13
    assert calls == ["rdap.org", "hop1.example", "hop2.example"]
    assert seen == [
        (f"https://{PUBLIC_IP}/domain/example.xyz", "rdap.org", "rdap.org"),
        (f"https://{PUBLIC_IP_2}/step1", "hop1.example", "hop1.example"),
        (f"https://{PUBLIC_IP_3}/final", "hop2.example", "hop2.example"),
    ]


def test_rdap_redirect_chain_to_private_is_blocked_at_that_hop():
    calls: list[str] = []
    requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request.headers.get("host") or "")
        if len(requests) == 1:
            return httpx.Response(
                302, headers={"location": "https://public.example/step"}
            )
        if len(requests) == 2:
            return httpx.Response(
                302, headers={"location": "https://127.0.0.1/final"}
            )
        raise AssertionError("must not follow redirect to private IP")

    mapping = {"rdap.org": [PUBLIC_IP], "public.example": [PUBLIC_IP_2]}
    assert (
        get_domain_age_days(
            "example.xyz",
            transport=httpx.MockTransport(handler),
            resolver=_resolver(mapping, calls),
        )
        is None
    )
    assert requests == ["rdap.org", "public.example"]
    assert calls == ["rdap.org", "public.example"]


def test_rdap_redirect_chain_to_private_hostname_is_blocked_at_that_hop():
    calls: list[str] = []
    requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request.headers.get("host") or "")
        if len(requests) == 1:
            return httpx.Response(
                302, headers={"location": "https://public.example/step"}
            )
        if len(requests) == 2:
            return httpx.Response(
                302, headers={"location": "https://internal.example/final"}
            )
        raise AssertionError("must not follow redirect to internal hostname")

    mapping = {
        "rdap.org": [PUBLIC_IP],
        "public.example": [PUBLIC_IP_2],
        "internal.example": ["10.0.0.1"],
    }
    assert (
        get_domain_age_days(
            "example.xyz",
            transport=httpx.MockTransport(handler),
            resolver=_resolver(mapping, calls),
        )
        is None
    )
    assert requests == ["rdap.org", "public.example"]
    assert calls == ["rdap.org", "public.example", "internal.example"]


def test_rdap_more_than_two_redirects_returns_none_without_following_third():
    calls: list[str] = []
    requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        return httpx.Response(
            302, headers={"location": "https://rdap.org/domain/example.xyz"}
        )

    assert (
        get_domain_age_days(
            "example.xyz",
            transport=httpx.MockTransport(handler),
            resolver=_resolver({"rdap.org": [PUBLIC_IP]}, calls),
        )
        is None
    )
    # Initial request + at most two followed redirects.
    assert len(requests) == 3
    assert calls == ["rdap.org", "rdap.org", "rdap.org"]


def test_rdap_dns_rebinding_second_answer_never_used():
    calls: list[str] = []
    seen_hosts: list[str] = []
    answers = [[PUBLIC_IP], ["127.0.0.1"]]

    def resolver(host: str) -> list[str]:
        calls.append(host)
        return answers.pop(0)

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        return _registration_response(12)

    age = get_domain_age_days(
        "example.xyz",
        transport=httpx.MockTransport(handler),
        resolver=resolver,
    )
    assert age is not None and 11 <= age <= 13
    assert calls == ["rdap.org"]
    assert seen_hosts == [PUBLIC_IP]


def test_rdap_failover_tries_next_validated_ip_without_reresolving():
    calls: list[str] = []
    seen_hosts: list[str] = []

    def resolver(host: str) -> list[str]:
        calls.append(host)
        return [PUBLIC_IP, PUBLIC_IP_2]

    def handler(request: httpx.Request) -> httpx.Response:
        seen_hosts.append(request.url.host)
        if request.url.host == PUBLIC_IP:
            raise httpx.ConnectError("first IP down", request=request)
        return _registration_response(12)

    age = get_domain_age_days(
        "example.xyz",
        transport=httpx.MockTransport(handler),
        resolver=resolver,
    )
    assert age is not None and 11 <= age <= 13
    assert calls == ["rdap.org"]
    assert seen_hosts == [PUBLIC_IP, PUBLIC_IP_2]


# --- Cache ---


def test_cache_hit_avoids_second_call(test_db):
    TestingSession = test_db
    calls: list[str] = []
    transport = _rdap_transport(days_ago=12, calls=calls)
    db = TestingSession()
    try:
        first = get_domain_age_cached(db, "example.xyz", transport=transport)
        second = get_domain_age_cached(db, "example.xyz", transport=transport)
    finally:
        db.close()
    assert first is not None and second is not None
    assert abs(first - 12) <= 1 and abs(second - 12) <= 1
    assert len(calls) == 1


def test_cache_expiry_with_fake_clock(test_db):
    TestingSession = test_db
    base = _now()
    db = TestingSession()
    try:
        # Fresh success: no network.
        db.add(
            DomainAgeCache(
                domain="fresh.test",
                created_on=base - datetime.timedelta(days=12),
                checked_at=base,
            )
        )
        # Stale success (8 days): refetch.
        db.add(
            DomainAgeCache(
                domain="stale.test",
                created_on=base - datetime.timedelta(days=100),
                checked_at=base - datetime.timedelta(days=8),
            )
        )
        # Fresh failure (30 min): no network, None.
        db.add(
            DomainAgeCache(
                domain="failfresh.test",
                created_on=None,
                checked_at=base - datetime.timedelta(minutes=30),
            )
        )
        # Stale failure (2 h): refetch.
        db.add(
            DomainAgeCache(
                domain="failstale.test",
                created_on=None,
                checked_at=base - datetime.timedelta(hours=2),
            )
        )
        db.commit()

        def boom(request: httpx.Request) -> httpx.Response:
            raise AssertionError("network must not be used on a fresh cache hit")

        no_net = httpx.MockTransport(boom)
        assert get_domain_age_cached(db, "fresh.test", transport=no_net, now=base) == 12
        assert get_domain_age_cached(db, "failfresh.test", transport=no_net, now=base) is None

        calls: list[str] = []
        age = get_domain_age_cached(
            db, "stale.test", transport=_rdap_transport(days_ago=5, calls=calls), now=base
        )
        assert age is not None and abs(age - 5) <= 1
        assert len(calls) == 1

        calls2: list[str] = []
        age2 = get_domain_age_cached(
            db,
            "failstale.test",
            transport=_rdap_transport(days_ago=9, calls=calls2),
            now=base,
        )
        assert age2 is not None and abs(age2 - 9) <= 1
        assert len(calls2) == 1
    finally:
        db.close()


def test_failure_caches_for_an_hour(test_db):
    TestingSession = test_db
    calls: list[str] = []
    transport = _rdap_transport(status=404, calls=calls)
    db = TestingSession()
    try:
        assert get_domain_age_cached(db, "missing.test", transport=transport) is None
        assert get_domain_age_cached(db, "missing.test", transport=transport) is None
    finally:
        db.close()
    assert len(calls) == 1

# --- Endpoints ---


def test_url_scan_with_new_domain_flags_it(test_db):
    app.dependency_overrides[get_age_lookup] = lambda: (lambda domain: 12)
    try:
        client = TestClient(app)
        r = client.post(
            "/api/scan",
            json={"type": "url", "input": "https://brand-new-shop.xyz/deal"},
        )
    finally:
        app.dependency_overrides.pop(get_age_lookup, None)
    assert r.status_code == 200, r.text
    codes = [f["rule_code"] for f in r.json()["findings"]]
    assert "DOMAIN_VERY_NEW" in codes


def test_url_scan_failed_lookup_adds_note_not_finding(test_db):
    client = TestClient(app)  # autouse fixture: age lookup returns None
    r = client.post(
        "/api/scan", json={"type": "url", "input": "https://some-shop.xyz/deal"}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    codes = [f["rule_code"] for f in body["findings"]]
    assert "DOMAIN_VERY_NEW" not in codes
    assert "DOMAIN_NEW" not in codes
    assert "We could not check how old this website is." in body["notes"]


def test_official_domains_skip_the_lookup(test_db):
    calls: list[str] = []

    def counting(domain: str) -> int | None:
        calls.append(domain)
        return 12

    app.dependency_overrides[get_age_lookup] = lambda: counting
    try:
        client = TestClient(app)
        r = client.post(
            "/api/scan",
            json={"type": "url", "input": "https://www.google.com/search"},
        )
    finally:
        app.dependency_overrides.pop(get_age_lookup, None)
    assert r.status_code == 200, r.text
    assert calls == []
    assert "DOMAIN_VERY_NEW" not in [f["rule_code"] for f in r.json()["findings"]]


def test_message_with_five_links_does_at_most_two_lookups(test_db):
    calls: list[str] = []

    def counting(domain: str) -> int | None:
        calls.append(domain)
        return 60

    app.dependency_overrides[get_age_lookup] = lambda: counting
    try:
        client = TestClient(app)
        text = " ".join(f"visit http://shop{i}.test/deal now" for i in range(5))
        r = client.post("/api/scan", json={"type": "message", "input": text})
    finally:
        app.dependency_overrides.pop(get_age_lookup, None)
    assert r.status_code == 200, r.text
    assert len(calls) == 2
    codes = [f["rule_code"] for f in r.json()["findings"]]
    assert codes.count("DOMAIN_NEW") == 1


def test_ip_host_skips_the_lookup(test_db):
    calls: list[str] = []

    def counting(domain: str) -> int | None:
        calls.append(domain)
        return 12

    app.dependency_overrides[get_age_lookup] = lambda: counting
    try:
        client = TestClient(app)
        r = client.post("/api/scan", json={"type": "url", "input": "http://93.184.216.34/"})
    finally:
        app.dependency_overrides.pop(get_age_lookup, None)
    assert r.status_code == 200, r.text
    assert calls == []
