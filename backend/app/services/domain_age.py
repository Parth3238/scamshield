"""Domain age via RDAP. Network failures always mean None, never raise."""

from __future__ import annotations

import datetime
import json
import re
from urllib.parse import quote, urljoin

import httpx
from sqlalchemy.orm import Session

from app.models.db_models import DomainAgeCache
from app.services.safe_fetch import (
    Resolver,
    build_wire_request,
    default_resolver,
    validate_public_https_url,
)

RDAP_BASE = "https://rdap.org/domain/"
RDAP_TIMEOUT = 3.0
RDAP_MAX_BYTES = 200 * 1024  # 200 KB
RDAP_MAX_REDIRECTS = 2
RDAP_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
RDAP_MAX_LOCATION_LENGTH = 2048

# Strict allow-list for the value placed into the RDAP URL: lowercase
# letters, digits, hyphens and dots only. Anything else returns None
# without any network call.
_DOMAIN_RE = re.compile(r"[a-z0-9.\-]+")


def _valid_domain(domain: str) -> str | None:
    cleaned = (domain or "").strip()
    if not cleaned or len(cleaned) >= 253:
        return None
    if _DOMAIN_RE.fullmatch(cleaned) is None:
        return None
    return cleaned


def _registration_date(data: object) -> datetime.datetime | None:
    if not isinstance(data, dict):
        return None
    events = data.get("events")
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict):
            continue
        if str(event.get("eventAction", "")).lower() != "registration":
            continue
        raw = event.get("eventDate")
        if not isinstance(raw, str) or not raw.strip():
            continue
        try:
            moment = datetime.datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        except ValueError:
            continue
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=datetime.timezone.utc)
        return moment
    return None


def get_domain_age_days(
    registered_domain: str,
    *,
    transport: httpx.BaseTransport | None = None,
    resolver: Resolver | None = None,
) -> int | None:
    """Return whole days since the domain was registered, or None.

    Queries the fixed trusted host rdap.org (never a user URL). Returns None
    for bad input and for every failure: timeout, 404, oversize body, bad
    JSON, missing date. Never raises. Certificate verification stays on.
    """
    domain = _valid_domain(registered_domain)
    if domain is None:
        return None
    try:
        with httpx.Client(
            follow_redirects=False, timeout=RDAP_TIMEOUT, transport=transport
        ) as client:
            created = _fetch_created_on(client, domain, resolver=resolver)
    except Exception:
        return None
    if created is None:
        return None
    now = datetime.datetime.now(datetime.timezone.utc)
    return max(0, (now - created).days)


CACHE_HIT_DAYS = 7
CACHE_MISS_HOURS = 1


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _as_aware(moment: datetime.datetime | None) -> datetime.datetime | None:
    if moment is None:
        return None
    if moment.tzinfo is None:
        return moment.replace(tzinfo=datetime.timezone.utc)
    return moment


def get_domain_age_cached(
    db: Session,
    registered_domain: str,
    *,
    transport: httpx.BaseTransport | None = None,
    now: datetime.datetime | None = None,
    resolver: Resolver | None = None,
) -> int | None:
    """Cached wrapper around get_domain_age_days.

    Successful lookups are reused for 7 days, failures for 1 hour. The
    `now` parameter exists so tests can move time with a fake clock.
    Never raises: database trouble falls back to a live lookup, and a
    failed lookup simply returns None.
    """
    domain = _valid_domain(registered_domain)
    if domain is None:
        return None
    moment = _as_aware(now) or _utcnow()
    try:
        row = db.query(DomainAgeCache).filter(DomainAgeCache.domain == domain).first()
    except Exception:
        row = None
    if row is not None:
        checked = _as_aware(row.checked_at)
        if checked is not None:
            age = moment - checked
            if row.created_on is not None:
                if age < datetime.timedelta(days=CACHE_HIT_DAYS):
                    created = _as_aware(row.created_on)
                    if created is not None:
                        return max(0, (moment - created).days)
            elif age < datetime.timedelta(hours=CACHE_MISS_HOURS):
                return None
    try:
        with httpx.Client(
            follow_redirects=False, timeout=RDAP_TIMEOUT, transport=transport
        ) as client:
            # Reuse the same parsing: fetch raw creation date via a helper.
            created_on = _fetch_created_on(client, domain, resolver=resolver)
    except Exception:
        created_on = None
    try:
        if row is None:
            row = DomainAgeCache(domain=domain)
            db.add(row)
        row.created_on = created_on
        row.checked_at = moment
        db.add(row)
        db.commit()
    except Exception:
        try:
            db.rollback()
        except Exception:  # nosec B110 - cache write is best-effort; lookup result is already known
            pass
    if created_on is None:
        return None
    return max(0, (moment - created_on).days)


def _redirect_target(current: str, location: str | None) -> str | None:
    """Resolve one Location header against the current URL, rejecting junk."""
    if not isinstance(location, str):
        return None
    target = location.strip()
    if not target or len(target) > RDAP_MAX_LOCATION_LENGTH:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in target):
        return None
    # Backslashes are interpreted differently by URL parsers/browsers and can
    # turn an apparent public host into a private one.
    if "\\" in target:
        return None
    # Reject malformed absolute URLs like "https://", "://host" or
    # "https:///path" instead of letting urljoin treat them as relative paths.
    if target.startswith("://"):
        return None
    scheme_part, sep, rest = target.partition("://")
    if sep:
        if (
            not scheme_part
            or not scheme_part[0].isalpha()
            or not all(c.isalnum() or c in "+.-" for c in scheme_part[1:])
        ):
            return None
        if not rest or rest[0] in "/?#":
            return None
    try:
        return urljoin(current, target)
    except Exception:
        return None


def _parse_created(response: httpx.Response) -> datetime.datetime | None:
    total = 0
    chunks: list[bytes] = []
    for chunk in response.iter_bytes(chunk_size=8192):
        total += len(chunk)
        if total > RDAP_MAX_BYTES:
            return None
        chunks.append(chunk)
    try:
        data = json.loads(b"".join(chunks).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    created = _registration_date(data)
    if created is None:
        return None
    return _as_aware(created)


def _fetch_created_on(
    client: httpx.Client,
    domain: str,
    *,
    resolver: Resolver | None = None,
) -> datetime.datetime | None:
    """Fetch the RDAP registration date with an existing client (testable).

    Every hop (including the initial rdap.org URL and each redirect target)
    is independently validated as public HTTPS/443, DNS-resolved once, pinned
    to a validated IP, and size-limited. Redirect destinations are validated
    before any request is sent to them.
    """
    active_resolver = resolver if resolver is not None else default_resolver
    url = RDAP_BASE + quote(domain, safe="")
    current = url
    for _ in range(RDAP_MAX_REDIRECTS + 1):
        try:
            parsed, pinned_ips = validate_public_https_url(
                current, resolver=active_resolver
            )
        except Exception:
            return None

        candidates: list[str | None] = list(pinned_ips) if pinned_ips else [None]
        next_url: str | None = None
        for candidate in candidates:
            wire_url, req_headers, req_ext = build_wire_request(parsed, candidate)
            try:
                with client.stream(
                    "GET", wire_url, headers=req_headers, extensions=req_ext
                ) as response:
                    if response.status_code in RDAP_REDIRECT_STATUSES:
                        location = response.headers.get("location")
                        response.close()
                        if not location:
                            return None
                        next_url = _redirect_target(current, location)
                        if next_url is None:
                            return None
                        break
                    if response.status_code != 200:
                        return None
                    return _parse_created(response)
            except httpx.ConnectError:
                # Try the next already-validated IP from the same resolution.
                continue
        if next_url is None:
            return None
        current = next_url
    return None
