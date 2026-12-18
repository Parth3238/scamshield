"""Rule-based URL analyzer. No network calls. Score weights are fixed here."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import parse_qsl, urlparse

from app.models.finding import Finding
from app.rules.brands import BRAND_OFFICIAL_DOMAINS
from app.rules.keywords import SCAM_KEYWORDS
from app.rules.loader import load_rules
from app.rules.tlds import SUSPICIOUS_TLDS
from app.services.text_utils import levenshtein

# Common two-part public suffixes we handle without a full PSL library.
TWO_PART_SUFFIXES = {
    "co.in",
    "co.uk",
    "com.au",
    "co.nz",
    "co.za",
    "com.br",
    "com.mx",
    "co.jp",
    "com.sg",
    "co.kr",
}


def get_registered_domain(host: str) -> str:
    """Return e.g. example.com from a.b.example.com.

    Simple approach: last 2 labels, or last 3 when ending in a known
    two-part suffix like co.in / com.au / co.uk.
    LIMITATION: this is not the full Public Suffix List, so it is wrong for
    suffixes like appspot.com, github.io, s3.amazonaws.com etc. where the
    real registered domain has more parts. Good enough for scoring, but a
    proper PSL library should replace this later.
    """
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return ""
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    labels = [p for p in h.split(".") if p]
    if len(labels) <= 2:
        return h
    last_two = ".".join(labels[-2:])
    if last_two in TWO_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def _tokens(text: str) -> set[str]:
    return set(p for p in re.split(r"[^a-z0-9]+", (text or "").lower()) if p)


# Re-exported here so old imports (app.services.url_analyzer.levenshtein)
# keep working after the move to text_utils.
__all__ = [  # noqa: F822
    "get_registered_domain",
    "levenshtein",
    "analyze_url",
]


def check_no_https(parsed) -> Finding | None:
    if (parsed.scheme or "").lower() == "http":
        return Finding("NO_HTTPS", 10, "This link uses http instead of https, so data is not encrypted.")
    return None


def check_ip_address_host(host: str) -> Finding | None:
    h = (host or "").strip().rstrip(".")
    if not h:
        return None
    try:
        ipaddress.ip_address(h)
        return Finding("IP_ADDRESS_HOST", 25, "This link uses an IP address instead of a normal website name, which is suspicious.")
    except ValueError:
        return None


def check_suspicious_tld(host: str) -> Finding | None:
    h = (host or "").lower()
    for tld in SUSPICIOUS_TLDS:
        if h == tld.lstrip(".") or h.endswith(tld):
            return Finding("SUSPICIOUS_TLD", 15, f"This link ends with {tld}, which scammers use often. Be careful.")
    return None


def check_at_symbol(url: str, parsed) -> Finding | None:
    # Only flag '@' in the network location (user info trick), not in path.
    if "@" in (parsed.netloc or ""):
        return Finding("AT_SYMBOL_IN_URL", 25, "This link has an @ sign hiding the real website address.")
    return None


def check_too_many_subdomains(host: str, registered: str) -> Finding | None:
    h = (host or "").lower().rstrip(".")
    if not h or not registered or h == registered:
        return None
    try:
        ipaddress.ip_address(h)
        return None
    except ValueError:
        pass
    if h.endswith("." + registered):
        sub = h[: -len(registered) - 1]
        levels = [p for p in sub.split(".") if p]
        if len(levels) > 3:
            return Finding("TOO_MANY_SUBDOMAINS", 10, "This link has too many parts before the main domain, which scammers use to confuse you.")
    return None


def check_long_url(url: str) -> Finding | None:
    if len(url or "") > 100:
        return Finding("LONG_URL", 5, "This link is very long, which scammers use to hide the real address.")
    return None


def check_punycode(host: str) -> Finding | None:
    if "xn--" in (host or "").lower():
        return Finding("PUNYCODE_DOMAIN", 20, "This link uses special foreign characters that can fake a real website name.")
    return None


def check_brand_in_subdomain(host: str, path_query: str, registered: str) -> Finding | None:
    host_l = (host or "").lower()
    combined_tokens = _tokens(host_l + " " + (path_query or ""))
    reg_l = (registered or "").lower()
    for brand, official in BRAND_OFFICIAL_DOMAINS.items():
        official_l = [d.lower() for d in official]
        if reg_l in official_l:
            continue  # real official domain, not abuse
        if brand.lower() in combined_tokens:
            return Finding(
                "BRAND_IN_SUBDOMAIN",
                30,
                f"This link mentions {brand} but does not go to the official {brand} website.",
            )
    return None


def check_lookalike(registered: str) -> Finding | None:
    reg = (registered or "").lower().rstrip(".")
    if not reg:
        return None
    try:
        ipaddress.ip_address(reg)
        return None
    except ValueError:
        pass
    for brand, official_list in BRAND_OFFICIAL_DOMAINS.items():
        for official in official_list:
            off = official.lower()
            if reg == off:
                continue  # exact official domain: never flag
            # Skip very short names (sbi, upi) to avoid false positives.
            sld = off.split(".")[0]
            if len(sld) < 4:
                continue
            if 1 <= levenshtein(reg, off) <= 2:
                return Finding(
                    "LOOKALIKE_DOMAIN",
                    35,
                    f"This website name looks almost the same as the real {brand} website, with 1-2 letters changed.",
                )
    return None


def check_scam_keywords(url: str) -> Finding | None:
    u = (url or "").lower()
    for kw in SCAM_KEYWORDS:
        if kw.lower() in u:
            return Finding("SCAM_KEYWORDS_IN_URL", 10, f"This link contains the word '{kw}', which scammers use to create fear or greed.")
    return None


def check_domain_age(age_days: int | None) -> Finding | None:
    """Flag a young domain by its RDAP age in days. Offline and pure.

    age_days None (unknown) and old domains (90+ days) give no finding.
    An old domain is never called safe: age alone proves nothing.
    """
    if age_days is None:
        return None
    try:
        age = int(age_days)
    except (TypeError, ValueError):
        return None
    if age < 30:
        return Finding(
            "DOMAIN_VERY_NEW",
            30,
            f"This website was created only {age} days ago. Scam sites are often brand new.",
        )
    if age < 90:
        return Finding(
            "DOMAIN_NEW",
            15,
            f"This website was created {age} days ago, which is quite new. Be careful.",
        )
    return None


def _chain_list(fetch_result) -> list[str]:
    if fetch_result is None:
        return []
    if isinstance(fetch_result, dict):
        chain = fetch_result.get("redirect_chain") or []
        return list(chain)
    chain = getattr(fetch_result, "redirect_chain", None) or []
    return list(chain)


def check_redirect_chain_long(fetch_result) -> Finding | None:
    chain = _chain_list(fetch_result)
    if chain and len(chain) - 1 > 2:
        return Finding("REDIRECT_CHAIN_LONG", 10, "This link jumps through too many redirects before reaching the final page.")
    return None


def check_redirect_cross_domain(fetch_result, original_url: str) -> Finding | None:
    chain = _chain_list(fetch_result)
    if not chain:
        return None
    first = chain[0]
    final = chain[-1]
    if isinstance(fetch_result, dict):
        final = fetch_result.get("final_url") or final
    else:
        final = getattr(fetch_result, "final_url", final) or final
    try:
        first_host = (urlparse(first).hostname or "").lower()
        final_host = (urlparse(final).hostname or "").lower()
    except Exception:
        return None
    if not first_host or not final_host:
        return None
    if get_registered_domain(first_host) != get_registered_domain(final_host):
        return Finding("REDIRECT_CROSS_DOMAIN", 15, "This link finally opens a different website than where it started.")
    return None


_HIDDEN_CHARACTERS = frozenset(
    "\u00ad\u180e\u200b\u200c\u200d\u200e\u200f\u2024"
    "\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064"
    "\u2066\u2067\u2068\u2069\ufeff"
)

_CONFUSABLES = {
    "\u0430": "a",  # Cyrillic a
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0456": "i",
    "\u0458": "j",
    "\u0455": "s",
    "\u0501": "d",
    "\u04bb": "h",
    "\u04cf": "l",
    "\u051b": "q",
    "\u051d": "w",
    "\u03b1": "a",  # Greek alpha
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03ba": "k",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c4": "t",
    "\u03c5": "u",
    "\u03c7": "x",
    "\u03bd": "v",
}

_LURE_WORDS = frozenset(
    {
        "account",
        "auth",
        "bank",
        "banking",
        "billing",
        "care",
        "claim",
        "customer",
        "gift",
        "helpdesk",
        "invoice",
        "kyc",
        "login",
        "netbanking",
        "offer",
        "official",
        "pay",
        "payment",
        "portal",
        "prize",
        "recovery",
        "refund",
        "reward",
        "secure",
        "security",
        "service",
        "services",
        "signin",
        "support",
        "unblock",
        "unlock",
        "update",
        "upi",
        "validate",
        "verification",
        "verify",
        "wallet",
        "webscr",
    }
)

_SENSITIVE_QUERY_PARAMS = frozenset(
    {
        "access_token",
        "accesskey",
        "account",
        "apikey",
        "api_key",
        "auth",
        "authorization",
        "bank",
        "beneficiary",
        "card",
        "card_number",
        "cardnumber",
        "credential",
        "credentials",
        "cvv",
        "kyc",
        "login",
        "otp",
        "passwd",
        "password",
        "payment",
        "pin",
        "pwd",
        "secret",
        "session",
        "session_id",
        "sessionid",
        "signin",
        "token",
        "upi",
        "verify",
        "wallet",
    }
)

_REDIRECT_PARAM_NAMES = frozenset(
    {
        "callback",
        "callback_url",
        "continue",
        "dest",
        "destination",
        "forward",
        "goto",
        "link",
        "next",
        "next_url",
        "out",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "redirecturl",
        "return",
        "return_to",
        "return_url",
        "returnurl",
        "target",
        "uri",
        "url",
    }
)

_ENCODED_DANGEROUS_RE = re.compile(
    r"%0[0-9a-f]|%1[0-9a-f]|%7f|%2f|%5c|%2e|%3f|%23|%26|%3d|%40|%3a|%25[0-9a-f]{2}",
    re.IGNORECASE,
)
_ENCODED_U_RE = re.compile(r"%u[0-9a-f]{4}", re.IGNORECASE)
_ENCODED_ANY_RE = re.compile(r"%[0-9a-f]{2}", re.IGNORECASE)
_NUMERIC_IP_HOST_RE = re.compile(
    r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", re.IGNORECASE
)


def _is_ip_host(host: str) -> bool:
    h = (host or "").strip().rstrip(".")
    if not h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _looks_like_ip_host(host: str) -> bool:
    h = (host or "").strip().rstrip(".")
    if _is_ip_host(h):
        return True
    return bool(h and _NUMERIC_IP_HOST_RE.fullmatch(h))


def _official_registered_domains() -> set[str]:
    return {
        domain.lower()
        for domains in BRAND_OFFICIAL_DOMAINS.values()
        for domain in domains
    }


def _registered_sld(registered: str) -> str:
    reg = (registered or "").strip().lower().rstrip(".")
    labels = [p for p in reg.split(".") if p]
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_PART_SUFFIXES:
        return labels[-3]
    if len(labels) >= 2:
        return labels[-2]
    return labels[0] if labels else ""


def _query_pairs(parsed) -> list[tuple[str, str]]:
    try:
        return parse_qsl(parsed.query or "", keep_blank_values=True)
    except Exception:
        return []


def _external_redirect_target(value: str, current_host: str) -> str | None:
    raw = (value or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    if raw.startswith("//"):
        candidate = "https:" + raw
    elif "://" in raw:
        candidate = raw
    else:
        if raw.startswith(("/", ".", "?")):
            return None
        candidate = "https://" + raw
    try:
        parsed = urlparse(candidate)
    except Exception:
        return None
    if (parsed.scheme or "").lower() not in {"http", "https"}:
        return None
    target_host = (parsed.hostname or "").lower().rstrip(".")
    current = (current_host or "").lower().rstrip(".")
    if not target_host or not current:
        return None
    target_reg = get_registered_domain(target_host)
    current_reg = get_registered_domain(current)
    if target_reg and current_reg and target_reg != current_reg:
        return target_host
    return None


def check_hidden_unicode_characters(url: str) -> Finding | None:
    for ch in url or "":
        if ch in _HIDDEN_CHARACTERS:
            return Finding(
                "HIDDEN_UNICODE_CHARACTER",
                20,
                "This link contains invisible Unicode characters, which can be used to hide or disguise parts of the address.",
            )
        try:
            if unicodedata.category(ch) == "Cf":
                return Finding(
                    "HIDDEN_UNICODE_CHARACTER",
                    20,
                    "This link contains invisible Unicode characters, which can be used to hide or disguise parts of the address.",
                )
        except TypeError:
            continue
    return None


def _unicode_script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    if ord(ch) < 128:
        return "LATIN"
    normalized = unicodedata.normalize("NFKC", ch)
    if normalized and normalized.isascii() and normalized.isalpha():
        return "LATIN"
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return None
    first = name.split(" ", 1)[0]
    if first == "LATIN":
        return "LATIN"
    return first


def check_mixed_script_domain(host: str) -> Finding | None:
    raw = (host or "").strip()
    if not raw or raw.isascii():
        return None
    scripts = {script for ch in raw if (script := _unicode_script(ch))}
    if len(scripts) < 2:
        return None
    if "LATIN" in scripts or scripts & {"CYRILLIC", "GREEK", "ARMENIAN"}:
        return Finding(
            "MIXED_SCRIPT_DOMAIN",
            25,
            "This website name mixes letters from different alphabets, which scammers use to imitate a real name.",
        )
    return None


def _confusable_ascii(text: str) -> str:
    out: list[str] = []
    for ch in unicodedata.normalize("NFKC", text or "").lower():
        out.append(_CONFUSABLES.get(ch, ch))
    return "".join(out)


def check_homoglyph_domain(host: str) -> Finding | None:
    raw = (host or "").strip().lower().rstrip(".")
    if not raw or raw.isascii() or "xn--" in raw or _is_ip_host(raw):
        return None
    normalized = unicodedata.normalize("NFKC", raw).lower().rstrip(".")
    mapped = _confusable_ascii(raw).strip(".")
    candidates = {candidate for candidate in (normalized, mapped) if candidate}
    if not candidates:
        return None

    raw_registered = get_registered_domain(raw)
    official_registered = {
        domain.lower(): get_registered_domain(domain.lower())
        for domain in _official_registered_domains()
    }
    for candidate in candidates:
        candidate_registered = get_registered_domain(candidate)
        if not candidate_registered or candidate_registered == raw_registered:
            if candidate != raw:
                continue
        candidate_tokens = _tokens(candidate)
        for brand, official_list in BRAND_OFFICIAL_DOMAINS.items():
            brand_l = brand.lower()
            if len(brand_l) >= 4 and brand_l in candidate_tokens:
                if candidate_registered not in _official_registered_domains():
                    return Finding(
                        "HOMOGLYPH_DOMAIN",
                        30,
                        f"This website name uses look-alike characters to imitate {brand}. Open the official app or type the address yourself.",
                    )
            for official in official_list:
                off = official.lower()
                off_registered = official_registered.get(off) or get_registered_domain(off)
                if candidate_registered == off or candidate_registered == off_registered:
                    return Finding(
                        "HOMOGLYPH_DOMAIN",
                        30,
                        f"This website name uses look-alike characters to imitate {brand}. Open the official app or type the address yourself.",
                    )
                off_sld = off.split(".")[0]
                if len(off_sld) >= 4 and 1 <= levenshtein(candidate_registered, off_registered or off) <= 2:
                    return Finding(
                        "HOMOGLYPH_DOMAIN",
                        30,
                        f"This website name uses look-alike characters to imitate {brand}. Open the official app or type the address yourself.",
                    )
    return None


def check_url_shortener(host: str, registered: str) -> Finding | None:
    shorteners = {d.lower() for d in load_rules().shortener_domains}
    h = (host or "").lower().rstrip(".")
    reg = (registered or "").lower().rstrip(".")
    if h in shorteners or reg in shorteners:
        return Finding(
            "URL_SHORTENER",
            15,
            "This link uses a link-shortening service, which hides the final website address. Open it only if you trust the sender.",
        )
    return None


def check_suspicious_query_param(parsed) -> Finding | None:
    for key, _value in _query_pairs(parsed):
        if (key or "").strip().lower() in _SENSITIVE_QUERY_PARAMS:
            return Finding(
                "SUSPICIOUS_QUERY_PARAM",
                10,
                "This link has a sensitive-looking value in its address, which scammers use to carry tokens, login details or payment data.",
            )
    return None


def check_external_redirect_param(parsed, host: str) -> Finding | None:
    for key, value in _query_pairs(parsed):
        if (key or "").strip().lower() not in _REDIRECT_PARAM_NAMES:
            continue
        if _external_redirect_target(value, host) is not None:
            return Finding(
                "EXTERNAL_REDIRECT_PARAM",
                15,
                "This link contains another website address in its parameters, so it may send you to a different site than it shows.",
            )
    return None


def check_lure_word_in_subdomain(host: str, registered: str) -> Finding | None:
    h = (host or "").lower().rstrip(".")
    reg = (registered or "").lower().rstrip(".")
    if not h or not reg or h == reg or not h.endswith("." + reg):
        return None
    if _is_ip_host(h) or _is_ip_host(reg):
        return None
    if reg in _official_registered_domains():
        return None
    sub = h[: -len(reg) - 1]
    if _tokens(sub) & _LURE_WORDS:
        return Finding(
            "LURE_WORD_IN_SUBDOMAIN",
            15,
            "This link puts words like login or secure in front of the real domain to make it look official.",
        )
    return None


def check_hyphenated_domain(registered: str) -> Finding | None:
    reg = (registered or "").lower().rstrip(".")
    if not reg or reg.startswith("xn--") or _is_ip_host(reg):
        return None
    if "xn--" in reg:
        return None
    if reg in _official_registered_domains():
        return None
    sld = _registered_sld(reg)
    if "-" not in sld:
        return None
    if _tokens(sld) & {brand.lower() for brand in BRAND_OFFICIAL_DOMAINS}:
        return None
    return Finding(
        "HYPHENATED_DOMAIN",
        10,
        "This website name uses hyphens to join several words, a common trick in fake login pages.",
    )


def check_url_encoding_obfuscation(url: str, host: str) -> Finding | None:
    raw = url or ""
    if "%" not in raw:
        return None
    if "%" in (host or ""):
        return _encoding_finding()
    if _ENCODED_U_RE.search(raw) or _ENCODED_DANGEROUS_RE.search(raw):
        return _encoding_finding()
    escapes = [m.group(0).lower() for m in _ENCODED_ANY_RE.finditer(raw)]
    if len([e for e in escapes if e != "%20"]) >= 4:
        return _encoding_finding()
    return None


def _encoding_finding() -> Finding:
    return Finding(
        "URL_ENCODING_OBFUSCATION",
        15,
        "This link hides parts of its address using encoded characters, which scammers use to disguise where it goes.",
    )


def _safe_chain(fetch_result) -> list[str]:
    return [u.strip() for u in _chain_list(fetch_result) if isinstance(u, str) and u.strip()]


def check_redirect_to_insecure_http(fetch_result) -> Finding | None:
    chain = _safe_chain(fetch_result)
    for previous, current in zip(chain, chain[1:]):
        try:
            prev_scheme = (urlparse(previous).scheme or "").lower()
            curr_scheme = (urlparse(current).scheme or "").lower()
        except Exception:
            continue
        if prev_scheme == "https" and curr_scheme == "http":
            return Finding(
                "REDIRECT_TO_INSECURE_HTTP",
                15,
                "This link starts on a secure page and then redirects to an unencrypted http page.",
            )
    return None


def check_redirect_to_ip_address(fetch_result) -> Finding | None:
    for hop in _safe_chain(fetch_result)[1:]:
        try:
            target_host = (urlparse(hop).hostname or "").strip()
        except Exception:
            continue
        if _looks_like_ip_host(target_host):
            return Finding(
                "REDIRECT_TO_IP_ADDRESS",
                25,
                "This link redirects to a bare number address instead of a normal website name, which is suspicious.",
            )
    return None


def check_shortener_in_redirect_chain(fetch_result) -> Finding | None:
    shorteners = {d.lower() for d in load_rules().shortener_domains}
    for hop in _safe_chain(fetch_result)[1:]:
        try:
            target_host = (urlparse(hop).hostname or "").lower().rstrip(".")
        except Exception:
            continue
        target_reg = get_registered_domain(target_host)
        if target_host in shorteners or target_reg in shorteners:
            return Finding(
                "SHORTENER_IN_REDIRECT_CHAIN",
                15,
                "This link redirects through a link-shortening service, which hides part of where it goes.",
            )
    return None


def check_redirect_loop(fetch_result) -> Finding | None:
    seen: set[str] = set()
    for hop in _safe_chain(fetch_result):
        key = hop.split("#", 1)[0].strip().lower()
        if key in seen:
            return Finding(
                "REDIRECT_LOOP",
                15,
                "This link keeps redirecting back to the same page, which can be used to confuse or trap you.",
            )
        seen.add(key)
    return None


def check_known_bad_domain(registered: str, db=None) -> Finding | None:
    """Flag registered domains the community has reported. Needs a db session."""
    if db is None or not registered:
        return None
    try:
        from app.services.indicators import is_known_bad

        if is_known_bad(db, "domain", registered):
            return Finding(
                "KNOWN_BAD_INDICATOR",
                50,
                "Other users have reported this website as unsafe. Treat it with care, but this alone does not prove it is a scam.",
            )
    except Exception:  # nosec B110 - community lookup is best-effort; analyzer must never crash
        pass
    return None


def analyze_url(url: str, fetch_result=None, db=None, age_days: int | None = None) -> list[Finding]:
    """Analyze a URL string. Optionally also analyze fetch_result chain.

    Pass db to also check the registered domain against community indicators.
    Pass age_days (from RDAP) to flag very new domains; None skips the check
    so this function stays offline and string-only.
    """
    parsed = urlparse(url or "")
    host = (parsed.hostname or "").lower()
    registered = get_registered_domain(host) if host else ""
    path_query = (parsed.path or "") + "?" + (parsed.query or "")

    findings: list[Finding] = []
    for f in (
        check_no_https(parsed),
        check_ip_address_host(host),
        check_suspicious_tld(host),
        check_at_symbol(url, parsed),
        check_too_many_subdomains(host, registered),
        check_long_url(url),
        check_punycode(host),
        check_brand_in_subdomain(host, path_query, registered),
        check_lookalike(registered),
        check_scam_keywords(url),
        check_hidden_unicode_characters(url),
        check_mixed_script_domain(host),
        check_homoglyph_domain(host),
        check_url_shortener(host, registered),
        check_suspicious_query_param(parsed),
        check_external_redirect_param(parsed, host),
        check_lure_word_in_subdomain(host, registered),
        check_hyphenated_domain(registered),
        check_url_encoding_obfuscation(url, host),
        check_domain_age(age_days),
        check_redirect_chain_long(fetch_result),
        check_redirect_cross_domain(fetch_result, url),
        check_redirect_to_insecure_http(fetch_result),
        check_redirect_to_ip_address(fetch_result),
        check_shortener_in_redirect_chain(fetch_result),
        check_redirect_loop(fetch_result),
        check_known_bad_domain(registered, db),
    ):
        if f is not None:
            findings.append(f)
    return findings
