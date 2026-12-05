"""Unit tests for the header checks — every check gets its happy path
and its failure modes. No network here, just dicts of headers."""

from headscore.checks import (
    check_coep,
    check_cookies,
    check_coop,
    check_corp,
    check_csp,
    check_content_type_options,
    check_frame_options,
    check_hsts,
    check_https_redirect,
    check_permissions_policy,
    check_referrer_policy,
    check_server_leak,
)

GOOD = {
    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
    "content-security-policy": (
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'"
    ),
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-embedder-policy": "require-corp",
    "cross-origin-resource-policy": "same-origin",
}


def test_hsts_full_marks():
    r = check_hsts(GOOD)
    assert (r.score, r.verdict) == (15, "pass")


def test_hsts_missing_is_a_fail():
    r = check_hsts({})
    assert (r.score, r.verdict) == (0, "fail")
    assert "max-age=31536000" in r.fix


def test_hsts_short_max_age_only_part_marks():
    r = check_hsts({"strict-transport-security": "max-age=86400"})
    assert r.score == 5 and r.verdict == "warn"


def test_hsts_six_months_and_no_subdomains():
    r = check_hsts({"strict-transport-security": "max-age=15768000"})
    assert r.score == 10


def test_hsts_max_age_zero_disables_it():
    r = check_hsts({"strict-transport-security": "max-age=0"})
    assert (r.score, r.verdict) == (0, "fail")


def test_hsts_unreadable_value():
    r = check_hsts({"strict-transport-security": "max-age=soon"})
    assert r.score == 0 and r.verdict == "fail"


def test_csp_full_marks():
    r = check_csp(GOOD)
    assert (r.score, r.verdict) == (20, "pass")


def test_csp_missing_is_a_fail():
    r = check_csp({})
    assert (r.score, r.verdict) == (0, "fail")


def test_csp_report_only_does_not_count_as_enforced():
    r = check_csp({"content-security-policy-report-only": "default-src 'self'"})
    assert r.score == 8 and r.verdict == "warn"


def test_csp_unsafe_inline_loses_marks():
    r = check_csp({"content-security-policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "object-src 'none'; base-uri 'self'"
    )})
    assert r.score == 14 and r.verdict == "warn"
    assert "unsafe-inline" in r.detail


def test_csp_nonce_saves_unsafe_inline():
    r = check_csp({
        "content-security-policy": (
            "default-src 'self'; script-src 'nonce-abc123' 'unsafe-inline'; "
            "object-src 'none'; base-uri 'self'"
        )
    })
    assert r.score == 20


def test_csp_wildcard_and_no_default_src_is_a_fail():
    r = check_csp({"content-security-policy": "script-src * 'unsafe-inline' 'unsafe-eval'"})
    assert r.score < 10 and r.verdict == "fail"


def test_frame_options_deny_and_sameorigin_pass():
    assert check_frame_options({"x-frame-options": "DENY"}).score == 10
    assert check_frame_options({"x-frame-options": "SAMEORIGIN"}).score == 10


def test_frame_options_missing_but_csp_covers_it():
    r = check_frame_options({"content-security-policy": "default-src 'self'; frame-ancestors 'none'"})
    assert (r.score, r.verdict) == (10, "pass")


def test_frame_options_missing_is_a_fail():
    assert check_frame_options({}).verdict == "fail"


def test_frame_options_allow_from_is_obsolete():
    r = check_frame_options({"x-frame-options": "ALLOW-FROM https://example.com"})
    assert (r.score, r.verdict) == (4, "warn")


def test_content_type_nosniff_passes_anything_else_fails():
    assert check_content_type_options(GOOD).score == 10
    assert check_content_type_options({}).verdict == "fail"
    assert check_content_type_options({"x-content-type-options": "sniff"}).score == 0


def test_referrer_policy_variants():
    assert check_referrer_policy({"referrer-policy": "no-referrer"}).score == 5
    assert check_referrer_policy({"referrer-policy": "unsafe-url"}).score == 0
    assert check_referrer_policy({"referrer-policy": "origin"}).score == 3
    # missing header: browsers default sensibly, so only a small penalty
    assert check_referrer_policy({}).score == 2


def test_referrer_policy_fallback_list_uses_last_entry():
    # browsers apply the last policy in the list they understand
    r = check_referrer_policy({
        "referrer-policy": "origin-when-cross-origin, strict-origin-when-cross-origin"
    })
    assert (r.score, r.verdict) == (5, "pass")
    r = check_referrer_policy({"referrer-policy": "strict-origin, unsafe-url"})
    assert r.score == 0


def test_permissions_policy_missing_is_warn_not_fail():
    r = check_permissions_policy({})
    assert (r.score, r.verdict) == (0, "warn")
    assert check_permissions_policy(GOOD).score == 5


def test_coop_variants():
    assert check_coop(GOOD).score == 5
    assert check_coop({"cross-origin-opener-policy": "same-origin-allow-popups"}).score == 3
    assert check_coop({"cross-origin-opener-policy": "unsafe-none"}).verdict == "fail"
    assert check_coop({}).verdict == "warn"


def test_coep_requires_require_corp():
    assert check_coep(GOOD).score == 5
    assert check_coep({"cross-origin-embedder-policy": "credentialless"}).score == 2
    assert check_coep({}).score == 0


def test_corp_variants():
    assert check_corp(GOOD).score == 5
    assert check_corp({"cross-origin-resource-policy": "same-site"}).score == 5
    assert check_corp({"cross-origin-resource-policy": "cross-origin"}).verdict == "fail"


def test_https_redirect_http_to_https_passes():
    r = check_https_redirect(
        "http://example.com", "https://example.com", [("http://example.com", 301)]
    )
    assert (r.score, r.verdict) == (15, "pass")


def test_https_redirect_staying_on_http_fails():
    r = check_https_redirect("http://example.com", "http://example.com", [])
    assert (r.score, r.verdict) == (0, "fail")


def test_https_direct_passes_too():
    r = check_https_redirect("https://example.com", "https://example.com", [])
    assert r.score == 15


def test_cookies_all_flags_pass():
    r = check_cookies({"set-cookie": "id=abc; Secure; HttpOnly; SameSite=Lax"})
    assert (r.score, r.verdict) == (5, "pass")


def test_cookies_no_cookies_is_fine():
    assert check_cookies({}).score == 5


def test_cookies_missing_secure_loses_marks():
    r = check_cookies({"set-cookie": "id=abc; HttpOnly; SameSite=Lax"})
    assert r.score == 3 and "Secure" in r.detail


def test_cookies_bare_cookie_fails():
    r = check_cookies({"set-cookie": "id=abc"})
    assert r.score == 0 and r.verdict == "fail"


def test_cookies_multiple_lines_checked_separately():
    # the fetcher joins repeated Set-Cookie headers with newlines
    r = check_cookies({
        "set-cookie": "good=1; Secure; HttpOnly; SameSite=Lax\nbad=2"
    })
    assert r.score == 0
    assert "bad" in r.detail


def test_server_leak_is_info_only():
    r = check_server_leak({"server": "nginx/1.18.0", "x-powered-by": "PHP/8.1"})
    assert r.weight == 0 and r.verdict == "info"
    assert "nginx" in r.detail
    assert check_server_leak({}).detail.startswith("no Server")


def test_header_lookup_is_case_insensitive():
    r = check_hsts({"Strict-Transport-Security": "max-age=31536000; includeSubDomains"})
    assert r.score == 15
