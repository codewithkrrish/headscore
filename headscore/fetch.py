"""Fetching: one GET per URL, manual redirect handling so the redirect
chain itself can be graded, and raw Set-Cookie lines preserved (urllib
mangles repeated Set-Cookie headers if you let it).

Everything that can go wrong on the network becomes a FetchError with a
plain-English message — the CLI prints it and exits 2 instead of
dumping a traceback on the user.
"""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

DEFAULT_TIMEOUT = 10
DEFAULT_USER_AGENT = "headscore/0.1 (+https://github.com/codewithkrrish/headscore)"
MAX_REDIRECTS = 5


class FetchError(Exception):
    """A URL could not be fetched at all (DNS, TLS, timeout, too many
    redirects, HTTP 4xx/5xx on the first hop)."""


@dataclass
class FetchResult:
    url: str  # what the user asked for, after normalisation
    final_url: str
    status: int
    headers: dict[str, str]  # lower-cased names; set-cookie lines joined with "\n"
    redirect_chain: list[tuple[str, int]] = field(default_factory=list)
    elapsed_ms: int = 0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib follows redirects silently; we want to see each hop, so
    this handler hands the raw 3xx response back instead of following
    it. (Overriding redirect_request to return None does NOT work on
    Python 3.12 — http_error_302 returns None for that case and the
    next handler in the chain raises HTTPError — so the error methods
    themselves are overridden.)"""

    def http_error_302(self, req, fp, code, msg, headers):  # noqa: N802
        return fp

    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


def normalise_url(raw: str) -> str:
    """Add https:// when the user typed a bare domain. Anything else is
    taken as-is, so http:// URLs stay http:// and get graded for it."""
    raw = raw.strip()
    if not raw:
        raise FetchError("empty URL")
    if "://" not in raw:
        return "https://" + raw
    return raw


def _build_opener(verify_tls: bool) -> urllib.request.OpenerDirector:
    if verify_tls:
        context = ssl.create_default_context()
    else:
        context = ssl._create_unverified_context()
    return urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=context))


def fetch_headers(
    raw_url: str,
    timeout: int = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
    max_redirects: int = MAX_REDIRECTS,
    verify_tls: bool = True,
) -> FetchResult:
    """Fetch one URL's response headers, following redirects manually.

    The body is never read — we only need the headers, and downloading a
    50 MB homepage to grade its headers would be silly.
    """
    url = normalise_url(raw_url)
    opener = _build_opener(verify_tls)
    chain: list[tuple[str, int]] = []
    started = time.monotonic()

    current = url
    for _hop in range(max_redirects + 1):
        request = urllib.request.Request(current, method="GET")
        request.add_header("User-Agent", user_agent)
        try:
            with opener.open(request, timeout=timeout) as response:
                status = response.status
                if status in (301, 302, 303, 307, 308):
                    location = response.headers.get("Location")
                    if not location:
                        raise FetchError(
                            f"{current} returned {status} with no Location header"
                        )
                    chain.append((current, status))
                    current = urllib.parse.urljoin(current, location)
                    continue
                headers = _flatten_headers(response.headers)
                return FetchResult(
                    url=url,
                    final_url=current,
                    status=status,
                    headers=headers,
                    redirect_chain=chain,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                )
        except urllib.error.HTTPError as exc:
            # 4xx/5xx still carry headers worth grading — but a bare 404
            # on a mistyped path would grade the wrong page, so only
            # accept error responses when we actually got headers back.
            if exc.headers is not None and exc.code in (401, 403):
                headers = _flatten_headers(exc.headers)
                return FetchResult(
                    url=url,
                    final_url=current,
                    status=exc.code,
                    headers=headers,
                    redirect_chain=chain,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                )
            raise FetchError(f"{current} returned HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise FetchError(
                    f"TLS certificate for {current} failed verification: "
                    f"{reason.verify_message or reason} "
                    "(use --insecure to grade it anyway)"
                ) from exc
            if isinstance(reason, TimeoutError):
                raise FetchError(f"timed out after {timeout}s waiting for {current}") from exc
            raise FetchError(f"could not reach {current}: {reason}") from exc
        except ssl.SSLCertVerificationError as exc:
            raise FetchError(
                f"TLS certificate for {current} failed verification "
                f"(use --insecure to grade it anyway)"
            ) from exc
        except TimeoutError as exc:
            raise FetchError(f"timed out after {timeout}s waiting for {current}") from exc

    raise FetchError(f"too many redirects (over {max_redirects}) starting from {url}")


def _flatten_headers(message) -> dict[str, str]:
    """Lower-case header names. Set-Cookie is special: a response can
    carry several, and joining them with commas corrupts Expires dates,
    so they are joined with newlines and split again in checks.py."""
    out: dict[str, str] = {}
    cookies: list[str] = []
    for name, value in message.items():
        key = name.lower()
        if key == "set-cookie":
            cookies.append(value)
        elif key not in out:
            out[key] = value
    if cookies:
        out["set-cookie"] = "\n".join(cookies)
    return out
