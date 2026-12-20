"""Unit tests for shared client-IP resolution behind trusted proxies."""

from __future__ import annotations

import socket

import pytest
from starlette.requests import Request

from app.core import client_ip as client_ip_module
from app.core.client_ip import client_ip, reset_proxy_cache


def _request(peer_host: str | None, headers=None) -> Request:
    raw_headers: list[tuple[bytes, bytes]] = []
    if headers is not None:
        items = headers.items() if isinstance(headers, dict) else headers
        for name, value in items:
            raw_headers.append(
                (name.lower().encode("latin-1"), value.encode("latin-1"))
            )
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "headers": raw_headers,
        "client": (peer_host, 12345) if peer_host is not None else None,
        "server": ("testserver", 80),
    }
    return Request(scope)


def test_untrusted_peer_ignores_forwarded_for():
    request = _request("198.51.100.20", {"X-Forwarded-For": "203.0.113.9"})
    assert client_ip(request) == "198.51.100.20"


def test_legacy_trust_proxy_flag_no_longer_trusts_any_peer(monkeypatch):
    monkeypatch.setenv("TRUST_PROXY", "true")
    request = _request("198.51.100.20", {"X-Forwarded-For": "203.0.113.9"})
    assert client_ip(request) == "198.51.100.20"


def test_configured_cidr_accepts_single_forwarded_ip(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/24")
    trusted = _request("10.0.0.5", {"X-Forwarded-For": "203.0.113.7"})
    assert client_ip(trusted) == "203.0.113.7"

    untrusted_peer = _request("10.0.1.5", {"X-Forwarded-For": "203.0.113.7"})
    assert client_ip(untrusted_peer) == "10.0.1.5"


def test_invalid_cidr_entries_fail_closed(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "not-a-cidr, 10.0.0.0/99")
    request = _request("10.0.0.5", {"X-Forwarded-For": "203.0.113.7"})
    assert client_ip(request) == "10.0.0.5"


def test_untrusted_peer_cannot_claim_trusted_source_with_xff(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/24")
    request = _request("198.51.100.20", {"X-Forwarded-For": "10.0.0.5"})
    assert client_ip(request) == "198.51.100.20"


def test_forwarded_ip_is_normalized(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/24")
    ipv6 = _request("10.0.0.5", {"X-Forwarded-For": "  2001:db8::1  "})
    assert client_ip(ipv6) == "2001:db8::1"

    mapped = _request("10.0.0.5", {"X-Forwarded-For": "::ffff:203.0.113.9"})
    assert client_ip(mapped) == "203.0.113.9"


def test_ipv6_trusted_cidr(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "2001:db8:1::/48")
    request = _request("2001:db8:1::5", {"X-Forwarded-For": "198.51.100.8"})
    assert client_ip(request) == "198.51.100.8"


@pytest.mark.parametrize(
    "header_value",
    [
        "",
        "   ",
        "not-an-ip",
        "203.0.113.1, 198.51.100.2",
        "203.0.113.1:443",
        "203.0.113.999",
        "203.0.113.1\r\n",
        "x" * 100,
        "fe80::1%eth0",
    ],
)
def test_malformed_forwarded_for_falls_back_to_peer(monkeypatch, header_value):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/24")
    request = _request("10.0.0.2", {"X-Forwarded-For": header_value})
    assert client_ip(request) == "10.0.0.2"


def test_missing_forwarded_for_falls_back_to_peer(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/24")
    request = _request("10.0.0.2")
    assert client_ip(request) == "10.0.0.2"


def test_duplicate_forwarded_for_headers_fall_back_to_peer(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/24")
    request = _request(
        "10.0.0.2",
        [
            ("X-Forwarded-For", "203.0.113.1"),
            ("X-Forwarded-For", "203.0.113.2"),
        ],
    )
    assert client_ip(request) == "10.0.0.2"


def test_missing_client_identity_is_unknown():
    request = _request(None)
    assert client_ip(request) == "unknown"


def test_invalid_hostname_config_is_ignored(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_HOSTS", "bad host;evil, ../frontend")

    def _unexpected_resolution(*args, **kwargs):
        raise AssertionError("invalid hostname must not be resolved")

    monkeypatch.setattr(
        client_ip_module.socket, "getaddrinfo", _unexpected_resolution
    )
    request = _request("10.0.0.5", {"X-Forwarded-For": "203.0.113.7"})
    assert client_ip(request) == "10.0.0.5"


def test_configured_hostname_resolves_and_refreshes_after_ip_change(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_HOSTS", "frontend")
    now = [100.0]
    answer = ["10.20.0.5"]
    calls: list[str] = []

    def fake_getaddrinfo(host, port, *args, **kwargs):
        calls.append(host)
        assert host == "frontend"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (answer[0], 0))]

    monkeypatch.setattr(client_ip_module, "_clock", lambda: now[0])
    monkeypatch.setattr(client_ip_module.socket, "getaddrinfo", fake_getaddrinfo)
    reset_proxy_cache()

    request_old = _request("10.20.0.5", {"X-Forwarded-For": "203.0.113.50"})
    assert client_ip(request_old) == "203.0.113.50"
    assert calls == ["frontend"]

    # Within the cache TTL no new DNS lookup is needed.
    assert client_ip(request_old) == "203.0.113.50"
    assert calls == ["frontend"]

    # A restarted proxy gets a new IP. Until the cache refreshes, the new peer
    # is untrusted and safely falls back to its peer IP.
    answer[0] = "10.20.0.6"
    now[0] += 3.0
    request_new = _request("10.20.0.6", {"X-Forwarded-For": "203.0.113.51"})
    assert client_ip(request_new) == "10.20.0.6"

    # After the TTL expires the hostname is re-resolved and trusted again.
    now[0] += 3.0
    assert client_ip(request_new) == "203.0.113.51"
    assert calls == ["frontend", "frontend"]


def test_dns_failure_fails_closed(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXY_HOSTS", "frontend")
    calls: list[str] = []

    def fake_getaddrinfo(host, port, *args, **kwargs):
        calls.append(host)
        raise socket.gaierror("name not known")

    monkeypatch.setattr(client_ip_module.socket, "getaddrinfo", fake_getaddrinfo)
    reset_proxy_cache()
    request = _request("10.20.0.5", {"X-Forwarded-For": "203.0.113.7"})
    assert client_ip(request) == "10.20.0.5"
    assert client_ip(request) == "10.20.0.5"
    assert calls == ["frontend"]
