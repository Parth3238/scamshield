"""Tests for advanced URL checks added for evidence-grounded scanning."""

from __future__ import annotations

from urllib.parse import urlparse

from app.services.scoring import calculate_score
from app.services.url_analyzer import (
    analyze_url,
    check_external_redirect_param,
    check_hidden_unicode_characters,
    check_homoglyph_domain,
    check_hyphenated_domain,
    check_lure_word_in_subdomain,
    check_redirect_loop,
    check_redirect_to_insecure_http,
    check_redirect_to_ip_address,
    check_shortener_in_redirect_chain,
    check_suspicious_query_param,
    check_url_encoding_obfuscation,
    check_url_shortener,
)


class FakeFetch:
    def __init__(self, chain):
        self.redirect_chain = list(chain)
        self.final_url = chain[-1] if chain else ""


def _codes(url: str, fetch_result=None) -> set[str]:
    return {finding.rule_code for finding in analyze_url(url, fetch_result)}


def test_unicode_lookalike_and_hidden_character_checks():
    hidden = analyze_url("https://ex\u200bample.com/login")
    assert "HIDDEN_UNICODE_CHARACTER" in {
        finding.rule_code for finding in hidden
    }

    mixed = analyze_url("https://p\u0430ytm.com/login")
    mixed_codes = {finding.rule_code for finding in mixed}
    assert "MIXED_SCRIPT_DOMAIN" in mixed_codes
    assert "HOMOGLYPH_DOMAIN" in mixed_codes

    fullwidth = analyze_url("https://\uff50\uff41\uff59\uff54\uff4d.com/login")
    assert "HOMOGLYPH_DOMAIN" in {
        finding.rule_code for finding in fullwidth
    }

    # Existing punycode handling stays in charge for ASCII punycode hosts.
    punycode_codes = _codes("http://xn--paytm-abc.com/login")
    assert "HOMOGLYPH_DOMAIN" not in punycode_codes
    assert "MIXED_SCRIPT_DOMAIN" not in punycode_codes
    assert "HYPHENATED_DOMAIN" not in punycode_codes
    scored = calculate_score(analyze_url("http://xn--paytm-abc.com/login"))
    assert scored.risk_score == 60
    assert scored.verdict == "suspicious"


def test_shortener_query_redirect_structural_and_encoding_checks():
    assert "URL_SHORTENER" in _codes("https://bit.ly/abc123")
    assert "URL_SHORTENER" in _codes("https://www.tinyurl.com/abc123")

    assert "SUSPICIOUS_QUERY_PARAM" in _codes(
        "https://example.com/shop?token=abc"
    )
    assert "SUSPICIOUS_QUERY_PARAM" not in _codes(
        "https://example.com/shop?utm_source=newsletter"
    )

    assert "EXTERNAL_REDIRECT_PARAM" in _codes(
        "https://example.com/shop?next=https%3A%2F%2Fevil.xyz%2Fsteal"
    )
    assert "EXTERNAL_REDIRECT_PARAM" not in _codes(
        "https://example.com/shop?next=https%3A%2F%2Fwww.example.com%2Fhome"
    )
    assert "EXTERNAL_REDIRECT_PARAM" not in _codes(
        "https://example.com/shop?next=%2Fhome"
    )

    assert "LURE_WORD_IN_SUBDOMAIN" in _codes(
        "https://secure-login.example.com/shop"
    )
    assert "LURE_WORD_IN_SUBDOMAIN" not in _codes(
        "https://secure.google.com/search"
    )

    assert "HYPHENATED_DOMAIN" in _codes("https://my-bank-login.com/shop")
    # Brand-token SLDs used by existing lookalike rules are not double-counted.
    paytm_codes = _codes("https://paytm-secure.xyz/login")
    assert "HYPHENATED_DOMAIN" not in paytm_codes
    scored = calculate_score(analyze_url("https://paytm-secure.xyz/login"))
    assert scored.risk_score == 60
    assert scored.verdict == "suspicious"

    assert "URL_ENCODING_OBFUSCATION" in _codes(
        "https://example.com/redirect%2F%2E%2E%2Flogin"
    )
    assert "URL_ENCODING_OBFUSCATION" in _codes(
        "https://example.com/a%252fescape"
    )
    assert "URL_ENCODING_OBFUSCATION" not in _codes(
        "https://example.com/my%20page"
    )


def test_single_weak_url_indicator_is_never_dangerous():
    findings = [
        check_hidden_unicode_characters("https://ex\u200bample.com"),
        check_homoglyph_domain("\uff50\uff41\uff59\uff54\uff4d.com"),
        check_url_shortener("bit.ly", "bit.ly"),
        check_suspicious_query_param(
            urlparse("https://example.com/shop?token=abc")
        ),
        check_external_redirect_param(
            urlparse("https://example.com/shop?next=https%3A%2F%2Fevil.xyz"),
            "example.com",
        ),
        check_lure_word_in_subdomain(
            "secure-login.example.com", "example.com"
        ),
        check_hyphenated_domain("my-bank-login.com"),
        check_url_encoding_obfuscation(
            "https://example.com/a%2e%2e%2fb", "example.com"
        ),
        check_redirect_to_insecure_http(
            FakeFetch(["https://a.com/", "http://b.com/"])
        ),
        check_redirect_to_ip_address(
            FakeFetch(["https://a.com/", "http://93.184.216.34/"])
        ),
        check_shortener_in_redirect_chain(
            FakeFetch(
                ["https://a.com/", "https://bit.ly/x", "https://b.com/"]
            )
        ),
        check_redirect_loop(
            FakeFetch(["https://a.com/x", "https://b.com/", "https://a.com/x"])
        ),
    ]
    assert all(finding is not None for finding in findings)
    for finding in findings:
        assert finding is not None
        scored = calculate_score([finding])
        assert scored.risk_score <= 30
        assert scored.verdict == "safe"


def test_redirect_chain_checks_only_report_observed_redirects():
    assert "REDIRECT_TO_INSECURE_HTTP" in _codes(
        "https://a.com/start",
        FakeFetch(["https://a.com/start", "http://b.com/final"]),
    )
    assert "REDIRECT_TO_IP_ADDRESS" in _codes(
        "https://a.com/start",
        FakeFetch(["https://a.com/start", "http://93.184.216.34/final"]),
    )
    assert "SHORTENER_IN_REDIRECT_CHAIN" in _codes(
        "https://a.com/start",
        FakeFetch(
            [
                "https://a.com/start",
                "https://bit.ly/x",
                "https://b.com/final",
            ]
        ),
    )
    assert "REDIRECT_LOOP" in _codes(
        "https://a.com/start",
        FakeFetch(
            ["https://a.com/start", "https://b.com/next", "https://a.com/start"]
        ),
    )

    # Address-only analysis has no redirect chain to inspect.
    address_only = _codes("https://bit.ly/abc123")
    assert "SHORTENER_IN_REDIRECT_CHAIN" not in address_only
    assert "REDIRECT_TO_INSECURE_HTTP" not in address_only
    assert "REDIRECT_TO_IP_ADDRESS" not in address_only
    assert "REDIRECT_LOOP" not in address_only

    # The starting hop itself is not treated as a redirect target.
    assert (
        check_redirect_to_ip_address(FakeFetch(["http://93.184.216.34/"]))
        is None
    )
    assert (
        check_shortener_in_redirect_chain(FakeFetch(["https://bit.ly/x"]))
        is None
    )


def test_safe_urls_remain_clean():
    safe_urls = [
        "https://www.google.com/search",
        "https://www.onlinesbi.com/",
        "https://www.paytm.com/",
        "https://example.com/my%20page",
    ]
    for url in safe_urls:
        scored = calculate_score(analyze_url(url))
        assert scored.risk_score == 0, (url, scored.findings)
        assert scored.verdict == "safe"
