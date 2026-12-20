"""Resolve the client IP used for rate limiting behind trusted proxies.

The direct TCP peer is the only identity trusted by default. Forwarding
headers such as ``X-Forwarded-For`` are client-controlled, so they are used
only when the peer is an explicitly configured trusted proxy source:

- ``TRUSTED_PROXY_CIDRS``: comma-separated IP addresses or CIDR ranges.
- ``TRUSTED_PROXY_HOSTS``: comma-separated DNS hostnames resolved at
  runtime, so dynamic container addresses can change without hardcoding IPs.

Uvicorn must run with ``--no-proxy-headers`` so ``request.client.host`` is
the real TCP peer and this module alone decides whether to trust forwarding
headers. A trusted proxy must overwrite (not append to) ``X-Forwarded-For``.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import threading
import time
from collections.abc import Callable

from fastapi import Request

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Re-resolve configured proxy hostnames periodically so a restarted proxy
# container with a new Docker IP becomes trusted without a backend restart.
_DNS_CACHE_TTL_SECONDS = 5.0
_DNS_FAILURE_TTL_SECONDS = 2.0

_host_cache: dict[str, tuple[float, tuple[IPAddress, ...]]] = {}
_cache_lock = threading.Lock()
_clock: Callable[[], float] = time.monotonic


def reset_proxy_cache() -> None:
    """Clear cached proxy hostname resolutions (tests and config reloads)."""
    with _cache_lock:
        _host_cache.clear()


def _parse_ip(value: str) -> IPAddress | None:
    """Parse one IP literal and normalize IPv4-mapped IPv6 to IPv4."""
    if not value:
        return None
    candidate = value.strip()
    if not candidate or len(candidate) > 64 or "%" in candidate:
        return None
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        mapped = address.ipv4_mapped
        if mapped is not None:
            return mapped
    return address


def _split_env(name: str) -> list[str]:
    return [part.strip() for part in os.getenv(name, "").split(",") if part.strip()]


def _trusted_networks() -> list[IPNetwork]:
    networks: list[IPNetwork] = []
    for raw in _split_env("TRUSTED_PROXY_CIDRS"):
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            # Invalid entries fail closed.
            continue
        if isinstance(network, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            networks.append(network)
    return networks


def _normalize_hostname(raw: str) -> str | None:
    host = raw.strip().rstrip(".").lower()
    if not host or len(host) > 253:
        return None
    if host.startswith(".") or ".." in host:
        return None
    for char in host:
        if not (char.isascii() and (char.isalnum() or char in "-._")):
            return None
    return host


def _resolve_host(host: str) -> tuple[IPAddress, ...]:
    now = _clock()
    with _cache_lock:
        cached = _host_cache.get(host)
        if cached is not None and now < cached[0]:
            return cached[1]

    addresses: set[IPAddress] = set()
    ttl = _DNS_CACHE_TTL_SECONDS
    try:
        for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
            sockaddr = info[4]
            address = _parse_ip(str(sockaddr[0]))
            if address is not None:
                addresses.add(address)
    except OSError:
        ttl = _DNS_FAILURE_TTL_SECONDS

    resolved = tuple(addresses)
    with _cache_lock:
        _host_cache[host] = (now + ttl, resolved)
    return resolved


def is_trusted_proxy(peer_host: str) -> bool:
    """Return True only when ``peer_host`` is a configured trusted proxy."""
    peer = _parse_ip(peer_host)
    if peer is None:
        return False
    for network in _trusted_networks():
        if peer.version == network.version and peer in network:
            return True
    for raw_host in _split_env("TRUSTED_PROXY_HOSTS"):
        host = _normalize_hostname(raw_host)
        if host is None:
            continue
        if peer in _resolve_host(host):
            return True
    return False


def _forwarded_client_ip(request: Request) -> IPAddress | None:
    """Return the forwarded IP only when a single well-formed value exists."""
    values = request.headers.getlist("x-forwarded-for")
    if len(values) != 1:
        return None
    raw_value = values[0]
    if "\r" in raw_value or "\n" in raw_value or "\x00" in raw_value:
        return None
    raw = raw_value.strip()
    if not raw or "," in raw:
        return None
    return _parse_ip(raw)


def client_ip(request: Request) -> str:
    """Return the canonical client IP for rate-limit keys.

    Uses the TCP peer address by default. If the peer is an explicitly
    configured trusted proxy and the request carries exactly one valid
    ``X-Forwarded-For`` IP, that IP is used. Missing, malformed, duplicate or
    chained forwarding values fall back to the peer so requests cannot dodge
    limits or collide into another client's bucket.
    """
    peer_host = request.client.host if request.client is not None else ""
    peer = _parse_ip(peer_host)
    if peer is not None:
        if is_trusted_proxy(str(peer)):
            forwarded = _forwarded_client_ip(request)
            if forwarded is not None:
                return str(forwarded)
        return str(peer)
    return peer_host or "unknown"
