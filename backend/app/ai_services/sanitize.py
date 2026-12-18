"""Sanitization helpers for AI prompts, retrieved text and generated output.

Everything coming from a user scan or a retrieved document is treated as
untrusted text. URL query strings/fragments, full UPI IDs, phone/card/OTP
numbers and common credential assignments are removed before text is sent to
an LLM or returned in an explanation. This module never makes network calls.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from app.services.redact import REDACTED, redact_pii

# Any scheme://... token in free text. The query and fragment are dropped so
# tokens in link parameters never reach an LLM or leave through the API.
_URI_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^\s<>\"']+")

# Bare links such as "evil.xyz/pay?token=..." need the same query/fragment
# stripping as scheme-prefixed links. Require a path/query/fragment so normal
# dotted words and abbreviations are left alone, and never match a domain
# inside an email address or an already-sanitized scheme://host.
_BARE_URI_RE = re.compile(
    r"(?<![@\w.-])(?<!://)"
    r"(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}"
    r"|localhost|(?:\d{1,3}\.){3}\d{1,3})"
    r"(?::\d{1,5})?"
    r"[/?#][^\s<>\"']*",
    re.IGNORECASE,
)

_EMAIL_RE = re.compile(
    r"(?i)\b[A-Z0-9._%+-]+@(?:[A-Z0-9-]+\.)+[A-Z]{2,63}\b"
)

_CRED_ASSIGN_RE = re.compile(
    r"(?i)\b(pass(?:word|wd|code)?|pin|cvv|otp|secret|token|api[_-]?key|"
    r"access[_-]?token|authorization|credentials?)\b"
    r"(\s*(?:is|was|[:=])\s*)([\"']?)([^\s,;\"']+)"
)

_CRED_DIRECT_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|passcode|cvv|otp|secret|token)\s+"
    r"([A-Za-z0-9!@#$%^&*._-]*\d[A-Za-z0-9!@#$%^&*._-]*)"
)

_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"
)

_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b"
)

# Protect the public cybercrime helpline number from the generic 4-digit OTP
# redactor when it is clearly used as a helpline reference.
_HELPLINE_RE = re.compile(
    r"(?i)(\b(?:cybercrime|cyber crime|helpline|report(?:ing)?|call|dial)\b"
    r"[^.\n]{0,25}?)\b1930\b"
)
_HELPLINE_SENTINEL = "__SCAMSHIELD_HELPLINE_1930__"

_SAFE_CREDENTIAL_VALUES = frozenset(
    {
        "a",
        "an",
        "any",
        "anyone",
        "correct",
        "for",
        "invalid",
        "is",
        "missing",
        "my",
        "needed",
        "never",
        "not",
        "optional",
        "private",
        "required",
        "safe",
        "someone",
        "the",
        "to",
        "was",
        "with",
        "wrong",
        "your",
    }
)


def _sanitize_uri(raw_uri: str) -> str:
    """Keep only scheme://host[:port]/path for a URI; drop all else."""
    text = (raw_uri or "").strip()
    if not text:
        return ""
    try:
        parsed = urlsplit(text)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return "[LINK]"
    if not scheme:
        return "[LINK]"
    if not host:
        return f"{scheme}://[REDACTED]"
    host_out = f"[{host}]" if ":" in host else host
    if port is not None and not (
        scheme in ("http", "https") and port in (80, 443)
    ):
        host_out = f"{host_out}:{port}"
    path = parsed.path or ""
    if len(path) > 200:
        path = path[:200] + "..."
    return f"{scheme}://{host_out}{path}"


def _sanitize_bare_uri(match: re.Match[str]) -> str:
    cleaned = _sanitize_uri("https://" + match.group(0))
    if cleaned.startswith("https://"):
        return cleaned[len("https://") :]
    return cleaned


def strip_sensitive_url_parts(text: str) -> str:
    """Remove query, fragment and userinfo from every link in free text."""
    if not isinstance(text, str) or not text:
        return text if isinstance(text, str) else ""
    cleaned = _URI_RE.sub(lambda match: _sanitize_uri(match.group(0)), text)
    return _BARE_URI_RE.sub(_sanitize_bare_uri, cleaned)


def sanitize_url(url: str) -> str:
    """Sanitize a single URL (scheme optional) without following it."""
    text = (url or "").strip()
    if not text:
        return ""
    if "://" in text:
        return _sanitize_uri(text)
    cleaned = _sanitize_uri("https://" + text.lstrip("/"))
    if cleaned.startswith("https://"):
        return cleaned[len("https://") :]
    return cleaned


def safe_source_url(url: object) -> str | None:
    """Return a sanitized http(s) source URL, or None when invalid."""
    if not isinstance(url, str) or not url.strip():
        return None
    text = url.strip()
    try:
        parsed = urlsplit(text)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
    except ValueError:
        return None
    if scheme not in ("http", "https") or not host:
        return None
    cleaned = _sanitize_uri(text)
    if not cleaned.startswith(("http://", "https://")):
        return None
    if "[REDACTED]" in cleaned:
        return None
    return cleaned


def _replace_credential_assignment(match: re.Match[str]) -> str:
    keyword, separator, quote, token = match.groups()
    cleaned = token.strip("\"'.,;:!?()[]{}").lower()
    if not quote and cleaned in _SAFE_CREDENTIAL_VALUES:
        return match.group(0)
    return f"{keyword}{separator}{REDACTED}"


def _redact_sensitive_values(text: str) -> str:
    protected = _HELPLINE_RE.sub(
        lambda match: f"{match.group(1)}{_HELPLINE_SENTINEL}", text
    )
    protected = _AUTH_SCHEME_RE.sub(
        lambda match: f"{match.group(1)} {REDACTED}", protected
    )
    protected = _JWT_RE.sub(REDACTED, protected)
    protected = _CRED_ASSIGN_RE.sub(
        _replace_credential_assignment, protected
    )
    protected = _CRED_DIRECT_RE.sub(
        lambda match: f"{match.group(1)} {REDACTED}", protected
    )
    protected = _EMAIL_RE.sub(REDACTED, protected)
    protected = redact_pii(protected)
    return protected.replace(_HELPLINE_SENTINEL, "1930")


def sanitize_scan_input_for_ai(
    input_type: str, raw_input: str, *, max_chars: int = 600
) -> str:
    """Prepare stored scan input for an LLM prompt without sensitive values."""
    raw = raw_input if isinstance(raw_input, str) else ""
    if input_type == "url":
        text = sanitize_url(raw)
    else:
        text = strip_sensitive_url_parts(raw)
    text = _redact_sensitive_values(text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > max_chars:
        text = text[:max_chars].rstrip() + "..."
    return text


def sanitize_ai_text(text: str, *, max_chars: int | None = None) -> str:
    """Sanitize untrusted or model-generated text before use or display."""
    if not isinstance(text, str) or not text:
        return ""
    cleaned = strip_sensitive_url_parts(text)
    cleaned = _redact_sensitive_values(cleaned).strip()
    if max_chars is not None and len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars].rstrip() + "..."
    return cleaned
