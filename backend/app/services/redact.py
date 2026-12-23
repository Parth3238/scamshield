"""Redact private values and sensitive URL parts before storing or logging.

Scanned URL query strings, fragments and userinfo can carry tokens, API keys,
session identifiers and credentials. They are not needed for scan history,
domain matching or AI explanations, so only ``scheme://host[:port]/path`` is
kept. PII redaction still applies to free-form message text.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

REDACTED = "[REDACTED]"

# name@bank, e.g. ram@okhdfc. Redact first so the name part is not left behind.
UPI_RE = re.compile(r"\b[a-zA-Z0-9._\-]{2,}@[a-zA-Z]{2,}\b")

# 12-19 digits with optional spaces/dashes, e.g. card numbers.
CARD_RE = re.compile(r"\b\d(?:[\s\-]?\d){11,18}\b")

# Indian phone numbers: optional +91, 10 digits starting 6-9, spaces/dashes allowed.
PHONE_RE = re.compile(r"(?<!\w)(?:\+?91[\s\-]?)?[6-9](?:[\s\-]?\d){9}\b")

# Short secret numbers like OTPs: 4-8 digits.
OTP_RE = re.compile(r"\b\d{4,8}\b")

# Any scheme://... link in free text. Query, fragment and userinfo are dropped
# so tokens in link parameters cannot be persisted or logged.
_URI_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s<>\"']+")

# Bare links such as "evil.xyz/pay?token=..." need the same treatment. Require
# a path/query/fragment so ordinary dotted words and email addresses are left
# alone, and never match an already-sanitized scheme://host link.
_BARE_URI_RE = re.compile(
    r"(?<![@\w.-])(?<!://)"
    r"(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}"
    r"|localhost|(?:\d{1,3}\.){3}\d{1,3})"
    r"(?::\d{1,5})?"
    r"[/?#][^\s<>\"']*",
    re.IGNORECASE,
)


def redact_pii(text: str) -> str:
    """Replace UPI IDs, card numbers, phone numbers and OTPs with [REDACTED]."""
    if not text:
        return text
    red = UPI_RE.sub(REDACTED, text)
    # Phone before card: "+91 9876543210" would otherwise look like 12 digits.
    red = PHONE_RE.sub(REDACTED, red)
    red = CARD_RE.sub(REDACTED, red)
    red = OTP_RE.sub(REDACTED, red)
    return red


def sanitize_url_for_storage(url: str) -> str:
    """Keep only scheme://host[:port]/path for a URL.

    Userinfo, query parameters and fragments are removed because they often
    hold credentials, tokens or session identifiers that storage does not
    need. Host and path stay intact so domain checks, indicator matching,
    redirect display and AI explanations keep working.
    """
    if not isinstance(url, str):
        return ""
    text = url.strip()
    if not text:
        return text

    had_scheme = "://" in text
    candidate = text if had_scheme else "https://" + text.lstrip("/")
    try:
        parsed = urlsplit(candidate)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        try:
            port = parsed.port
        except ValueError:
            port = None
        path = parsed.path or ""
    except (ValueError, AttributeError):
        # Fail closed for malformed URLs: drop fragment, query and userinfo.
        head = text.split("#", 1)[0].split("?", 1)[0]
        if "://" in head:
            scheme, _, rest = head.partition("://")
            if "@" in rest:
                rest = rest.rsplit("@", 1)[1]
            return f"{scheme}://{rest}"
        if "@" in head:
            head = head.rsplit("@", 1)[1]
        return head

    if not host:
        if not had_scheme:
            return REDACTED
        return f"{scheme}://{REDACTED}" if scheme else REDACTED

    host_out = f"[{host}]" if ":" in host else host
    default_port = {"http": 80, "https": 443}.get(scheme)
    if port is not None and port != default_port:
        host_out += f":{port}"
    cleaned = f"{scheme}://{host_out}{path}"
    if not had_scheme and cleaned.startswith("https://"):
        return cleaned[len("https://") :]
    return cleaned


def strip_sensitive_url_parts(text: str) -> str:
    """Remove credentials, query and fragment from every link in free text."""
    if not isinstance(text, str) or not text:
        return text if isinstance(text, str) else ""
    cleaned = _URI_RE.sub(
        lambda match: sanitize_url_for_storage(match.group(0)), text
    )
    return _BARE_URI_RE.sub(
        lambda match: sanitize_url_for_storage(match.group(0)), cleaned
    )


def redact_for_storage(text: str) -> str:
    """Redact URL secrets and PII before saving free-form user text."""
    if not isinstance(text, str) or not text:
        return text if isinstance(text, str) else ""
    return redact_pii(strip_sensitive_url_parts(text))
