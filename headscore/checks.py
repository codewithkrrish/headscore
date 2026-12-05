"""The header checks themselves.

Each check takes the response headers (and, for the transport check, the
redirect chain) and returns a CheckResult: a score out of its weight, a
verdict, a one-line explanation, and a fix you can paste into a server
config. Nothing here does any network I/O, which is what makes the whole
thing easy to test.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CheckResult:
    """One check's outcome."""

    id: str
    title: str
    weight: int
    score: int
    verdict: str  # "pass" | "warn" | "fail" | "info"
    detail: str
    fix: str = ""


def _get(headers: dict[str, str], name: str) -> str | None:
    """Case-insensitive header lookup. Headers arrive lower-cased from
    the fetcher, but tests pass plain dicts, so normalise here too."""
    lowered = {k.lower(): v for k, v in headers.items()}
    value = lowered.get(name.lower())
    return value.strip() if value else None


def _parse_max_age(value: str) -> int | None:
    for part in value.split(";"):
        part = part.strip()
        if part.lower().startswith("max-age="):
            try:
                return int(part.split("=", 1)[1])
            except ValueError:
                return None
    return None


def check_hsts(headers: dict[str, str]) -> CheckResult:
    value = _get(headers, "strict-transport-security")
    if value is None:
        return CheckResult(
            id="hsts",
            title="Strict-Transport-Security",
            weight=15,
            score=0,
            verdict="fail",
            detail="header missing — browsers will happily talk plain HTTP",
            fix="Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        )
    max_age = _parse_max_age(value)
    has_subdomains = "includesubdomains" in value.lower().replace(" ", "")
    if max_age is None:
        return CheckResult(
            id="hsts",
            title="Strict-Transport-Security",
            weight=15,
            score=0,
            verdict="fail",
            detail=f"present but unreadable: {value!r}",
            fix="Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        )
    if max_age == 0:
        return CheckResult(
            id="hsts",
            title="Strict-Transport-Security",
            weight=15,
            score=0,
            verdict="fail",
            detail="max-age=0 disables HSTS entirely",
            fix="Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        )
    if max_age >= 31_536_000 and has_subdomains:
        return CheckResult(
            id="hsts",
            title="Strict-Transport-Security",
            weight=15,
            score=15,
            verdict="pass",
            detail=f"max-age={max_age}, includeSubDomains set",
        )
    if max_age >= 31_536_000:
        return CheckResult(
            id="hsts",
            title="Strict-Transport-Security",
            weight=15,
            score=12,
            verdict="warn",
            detail=f"max-age={max_age}, but no includeSubDomains",
            fix="Add includeSubDomains: max-age=31536000; includeSubDomains",
        )
    if max_age >= 15_552_000:
        return CheckResult(
            id="hsts",
            title="Strict-Transport-Security",
            weight=15,
            score=10,
            verdict="warn",
            detail=f"max-age={max_age} — under a year, browsers forget it sooner",
            fix="Raise max-age to 31536000 (one year) and add includeSubDomains",
        )
    return CheckResult(
        id="hsts",
        title="Strict-Transport-Security",
        weight=15,
        score=5,
        verdict="warn",
        detail=f"max-age={max_age} is very short",
        fix="Raise max-age to 31536000 (one year) and add includeSubDomains",
    )


def _csp_directives(value: str) -> dict[str, list[str]]:
    """Split a CSP value into {directive: [sources]}. Malformed bits are
    kept as empty-source directives rather than crashing the parse."""
    out: dict[str, list[str]] = {}
    for chunk in value.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = chunk.split()
        out[parts[0].lower()] = [p.strip("'\"") for p in parts[1:]]
    return out


def check_csp(headers: dict[str, str]) -> CheckResult:
    value = _get(headers, "content-security-policy")
    report_only = _get(headers, "content-security-policy-report-only")
    if value is None:
        if report_only is not None:
            return CheckResult(
                id="csp",
                title="Content-Security-Policy",
                weight=20,
                score=8,
                verdict="warn",
                detail="only a Report-Only policy — it logs violations but blocks nothing",
                fix="Ship the same policy as Content-Security-Policy (enforcing), not just Report-Only",
            )
        return CheckResult(
            id="csp",
            title="Content-Security-Policy",
            weight=20,
            score=0,
            verdict="fail",
            detail="header missing — any injected script runs",
            fix="Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'",
        )

    directives = _csp_directives(value)
    score = 20
    notes: list[str] = []

    # The fallback chain: script-src falls back to default-src, so check
    # whichever one actually governs scripts.
    script_sources = directives.get("script-src", directives.get("default-src", []))
    has_nonce_or_hash = any(
        s.startswith(("nonce-", "sha256-", "sha384-", "sha512-"))
        for s in script_sources
    )
    strict_dynamic = "strict-dynamic" in script_sources

    if "default-src" not in directives:
        score -= 8
        notes.append("no default-src fallback")
    if "unsafe-inline" in script_sources and not (has_nonce_or_hash or strict_dynamic):
        score -= 6
        notes.append("allows 'unsafe-inline' scripts")
    if "unsafe-eval" in script_sources:
        score -= 4
        notes.append("allows 'unsafe-eval'")
    broad = [s for s in script_sources if s in ("*", "data:", "blob:", "https:", "http:")]
    if broad:
        score -= 4
        notes.append(f"broad script sources: {', '.join(broad)}")
    if "http:" in directives.get("default-src", []) or "http:" in script_sources:
        # already counted above if it came via script-src; only note once
        pass
    if directives.get("object-src") != ["none"]:
        score -= 2
        notes.append("no object-src 'none'")
    if "base-uri" not in directives:
        score -= 2
        notes.append("no base-uri")

    score = max(score, 0)
    if score == 20:
        return CheckResult(
            id="csp",
            title="Content-Security-Policy",
            weight=20,
            score=20,
            verdict="pass",
            detail="solid policy — default-src set, no unsafe-inline/eval, no wildcards",
        )
    if score >= 12:
        return CheckResult(
            id="csp",
            title="Content-Security-Policy",
            weight=20,
            score=score,
            verdict="warn",
            detail="; ".join(notes),
            fix="Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'",
        )
    return CheckResult(
        id="csp",
        title="Content-Security-Policy",
        weight=20,
        score=score,
        verdict="fail",
        detail="; ".join(notes),
        fix="Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'",
    )


def check_frame_options(headers: dict[str, str]) -> CheckResult:
    value = _get(headers, "x-frame-options")
    csp = _get(headers, "content-security-policy") or ""
    frame_ancestors = "frame-ancestors" in _csp_directives(csp)
    if value is None:
        if frame_ancestors:
            return CheckResult(
                id="frame-options",
                title="X-Frame-Options",
                weight=10,
                score=10,
                verdict="pass",
                detail="no X-Frame-Options, but CSP frame-ancestors covers it",
            )
        return CheckResult(
            id="frame-options",
            title="X-Frame-Options",
            weight=10,
            score=0,
            verdict="fail",
            detail="header missing — the page can be framed by anyone",
            fix="X-Frame-Options: DENY   (or SAMEORIGIN if you frame yourself)",
        )
    clean = value.strip().upper()
    if clean in ("DENY", "SAMEORIGIN"):
        return CheckResult(
            id="frame-options",
            title="X-Frame-Options",
            weight=10,
            score=10,
            verdict="pass",
            detail=f"set to {clean}",
        )
    if clean.startswith("ALLOW-FROM"):
        return CheckResult(
            id="frame-options",
            title="X-Frame-Options",
            weight=10,
            score=4,
            verdict="warn",
            detail="ALLOW-FROM is obsolete — modern browsers ignore it",
            fix="Use CSP frame-ancestors instead, e.g. frame-ancestors 'self'",
        )
    return CheckResult(
        id="frame-options",
        title="X-Frame-Options",
        weight=10,
        score=4,
        verdict="warn",
        detail=f"unrecognised value: {value!r}",
        fix="X-Frame-Options: DENY   (or SAMEORIGIN if you frame yourself)",
    )


def check_content_type_options(headers: dict[str, str]) -> CheckResult:
    value = _get(headers, "x-content-type-options")
    if value is not None and value.strip().lower() == "nosniff":
        return CheckResult(
            id="content-type-options",
            title="X-Content-Type-Options",
            weight=10,
            score=10,
            verdict="pass",
            detail="nosniff — browsers won't guess content types",
        )
    if value is None:
        detail = "header missing — browsers may sniff content types"
    else:
        detail = f"unexpected value: {value!r}"
    return CheckResult(
        id="content-type-options",
        title="X-Content-Type-Options",
        weight=10,
        score=0,
        verdict="fail",
        detail=detail,
        fix="X-Content-Type-Options: nosniff",
    )


_STRONG_REFERRER = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}


def check_referrer_policy(headers: dict[str, str]) -> CheckResult:
    value = _get(headers, "referrer-policy")
    if value is None:
        # Browsers default to strict-origin-when-cross-origin these days,
        # so a missing header is a small deal, not a failure.
        return CheckResult(
            id="referrer-policy",
            title="Referrer-Policy",
            weight=5,
            score=2,
            verdict="warn",
            detail="header missing (browsers fall back to strict-origin-when-cross-origin)",
            fix="Referrer-Policy: strict-origin-when-cross-origin",
        )
    # A Referrer-Policy can be a comma-separated fallback list
    # ("origin-when-cross-origin, strict-origin-when-cross-origin") —
    # browsers use the last policy in the list they understand, so
    # that is the one that actually applies.
    clean = value.strip().lower().split(",")[-1].strip()
    if clean in _STRONG_REFERRER:
        return CheckResult(
            id="referrer-policy",
            title="Referrer-Policy",
            weight=5,
            score=5,
            verdict="pass",
            detail=f"set to {clean}",
        )
    if clean == "unsafe-url":
        return CheckResult(
            id="referrer-policy",
            title="Referrer-Policy",
            weight=5,
            score=0,
            verdict="fail",
            detail="unsafe-url leaks the full URL to every site you link to",
            fix="Referrer-Policy: strict-origin-when-cross-origin",
        )
    return CheckResult(
        id="referrer-policy",
        title="Referrer-Policy",
        weight=5,
        score=3,
        verdict="warn",
        detail=f"set to {clean} — leaks more than it needs to",
        fix="Referrer-Policy: strict-origin-when-cross-origin",
    )


def check_permissions_policy(headers: dict[str, str]) -> CheckResult:
    value = _get(headers, "permissions-policy")
    if value is None:
        return CheckResult(
            id="permissions-policy",
            title="Permissions-Policy",
            weight=5,
            score=0,
            verdict="warn",
            detail="header missing — camera, mic and geolocation stay available to the page",
            fix="Permissions-Policy: camera=(), microphone=(), geolocation=()",
        )
    return CheckResult(
        id="permissions-policy",
        title="Permissions-Policy",
        weight=5,
        score=5,
        verdict="pass",
        detail="present — powerful features are gated",
    )


def check_coop(headers: dict[str, str]) -> CheckResult:
    value = _get(headers, "cross-origin-opener-policy")
    if value is None:
        return CheckResult(
            id="coop",
            title="Cross-Origin-Opener-Policy",
            weight=5,
            score=0,
            verdict="warn",
            detail="header missing — the page shares a browsing context with cross-origin openers",
            fix="Cross-Origin-Opener-Policy: same-origin",
        )
    clean = value.strip().lower()
    if clean == "same-origin":
        return CheckResult(
            id="coop",
            title="Cross-Origin-Opener-Policy",
            weight=5,
            score=5,
            verdict="pass",
            detail="same-origin",
        )
    if clean == "same-origin-allow-popups":
        return CheckResult(
            id="coop",
            title="Cross-Origin-Opener-Policy",
            weight=5,
            score=3,
            verdict="warn",
            detail="same-origin-allow-popups keeps popup windows in the same context",
            fix="Cross-Origin-Opener-Policy: same-origin",
        )
    return CheckResult(
        id="coop",
        title="Cross-Origin-Opener-Policy",
        weight=5,
        score=0,
        verdict="fail",
        detail=f"unsafe-none — no opener isolation at all",
        fix="Cross-Origin-Opener-Policy: same-origin",
    )


def check_coep(headers: dict[str, str]) -> CheckResult:
    value = _get(headers, "cross-origin-embedder-policy")
    if value is None:
        return CheckResult(
            id="coep",
            title="Cross-Origin-Embedder-Policy",
            weight=5,
            score=0,
            verdict="warn",
            detail="header missing — needed together with COOP for full cross-origin isolation",
            fix="Cross-Origin-Embedder-Policy: require-corp",
        )
    if value.strip().lower() == "require-corp":
        return CheckResult(
            id="coep",
            title="Cross-Origin-Embedder-Policy",
            weight=5,
            score=5,
            verdict="pass",
            detail="require-corp",
        )
    return CheckResult(
        id="coep",
        title="Cross-Origin-Embedder-Policy",
        weight=5,
        score=2,
        verdict="warn",
        detail=f"set to {value.strip()!r} — only require-corp gives full isolation",
        fix="Cross-Origin-Embedder-Policy: require-corp",
    )


def check_corp(headers: dict[str, str]) -> CheckResult:
    value = _get(headers, "cross-origin-resource-policy")
    if value is None:
        return CheckResult(
            id="corp",
            title="Cross-Origin-Resource-Policy",
            weight=5,
            score=0,
            verdict="warn",
            detail="header missing — other origins can load this site's resources",
            fix="Cross-Origin-Resource-Policy: same-origin",
        )
    clean = value.strip().lower()
    if clean in ("same-origin", "same-site"):
        return CheckResult(
            id="corp",
            title="Cross-Origin-Resource-Policy",
            weight=5,
            score=5,
            verdict="pass",
            detail=f"set to {clean}",
        )
    return CheckResult(
        id="corp",
        title="Cross-Origin-Resource-Policy",
        weight=5,
        score=0,
        verdict="fail",
        detail=f"set to {clean} — cross-origin loads are allowed",
        fix="Cross-Origin-Resource-Policy: same-origin",
    )


def check_https_redirect(
    start_url: str, final_url: str, redirect_chain: list[tuple[str, int]]
) -> CheckResult:
    """Did the request end up on HTTPS? A plain-HTTP site that never
    redirects scores zero here — that is the single biggest finding."""
    if final_url.lower().startswith("https://"):
        if start_url.lower().startswith("http://"):
            hops = len(redirect_chain)
            return CheckResult(
                id="https-redirect",
                title="HTTPS redirect",
                weight=15,
                score=15,
                verdict="pass",
                detail=f"http:// redirected to https:// in {hops} hop(s)",
            )
        return CheckResult(
            id="https-redirect",
            title="HTTPS redirect",
            weight=15,
            score=15,
            verdict="pass",
            detail="served over HTTPS directly",
        )
    return CheckResult(
        id="https-redirect",
        title="HTTPS redirect",
        weight=15,
        score=0,
        verdict="fail",
        detail="final URL is still plain HTTP — everything is readable in transit",
        fix="Redirect all HTTP traffic to HTTPS (301) and add HSTS",
    )


def check_cookies(headers: dict[str, str]) -> CheckResult:
    """Light cookie audit. urllib collapses repeated Set-Cookie headers
    into one comma-joined value, so the fetcher passes the raw list
    through instead — see fetch.py."""
    raw = headers.get("set-cookie", "")
    cookies = [c.strip() for c in raw.split("\n") if c.strip()]
    if not cookies:
        return CheckResult(
            id="cookies",
            title="Cookie flags",
            weight=5,
            score=5,
            verdict="pass",
            detail="no cookies set — nothing to flag",
        )
    score = 5
    problems: list[str] = []
    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip() or "(unnamed)"
        lowered = cookie.lower()
        if "secure" not in lowered:
            score -= 2
            problems.append(f"{name}: missing Secure")
        if "httponly" not in lowered:
            score -= 2
            problems.append(f"{name}: missing HttpOnly")
        if "samesite" not in lowered:
            score -= 1
            problems.append(f"{name}: missing SameSite")
    score = max(score, 0)
    if score == 5:
        return CheckResult(
            id="cookies",
            title="Cookie flags",
            weight=5,
            score=5,
            verdict="pass",
            detail=f"{len(cookies)} cookie(s), all with Secure, HttpOnly and SameSite",
        )
    if score >= 3:
        verdict = "warn"
    else:
        verdict = "fail"
    return CheckResult(
        id="cookies",
        title="Cookie flags",
        weight=5,
        score=score,
        verdict=verdict,
        detail="; ".join(problems),
        fix="Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax",
    )


def check_server_leak(headers: dict[str, str]) -> CheckResult:
    """Info-only: leaking Server/X-Powered-By doesn't break the grade,
    but it hands attackers the exact version to look up exploits for."""
    leaks = []
    for name in ("server", "x-powered-by", "x-aspnet-version"):
        value = _get(headers, name)
        if value:
            leaks.append(f"{name}: {value}")
    if not leaks:
        return CheckResult(
            id="server-leak",
            title="Version leak",
            weight=0,
            score=0,
            verdict="info",
            detail="no Server or X-Powered-By header — good",
        )
    return CheckResult(
        id="server-leak",
        title="Version leak",
        weight=0,
        score=0,
        verdict="info",
        detail="reveals " + "; ".join(leaks),
        fix="Hide it: server_tokens off; (nginx) or ServerTokens Prod (Apache)",
    )


#: Every check that runs on a response, in display order.
HEADER_CHECKS = (
    check_hsts,
    check_csp,
    check_frame_options,
    check_content_type_options,
    check_referrer_policy,
    check_permissions_policy,
    check_coop,
    check_coep,
    check_corp,
    check_cookies,
    check_server_leak,
)
