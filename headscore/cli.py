"""Command line: thin on purpose. It parses flags, grades each URL,
prints the report, and picks the exit code. All the real work lives in
fetch.py, checks.py and grade.py.

Exit codes:
  0  every site graded at or above --fail-below (or no threshold given)
  1  a site graded below --fail-below, or a URL could not be fetched
  2  usage error (bad flags, missing file, refusing to overwrite --out)
"""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .checks import HEADER_CHECKS, check_https_redirect
from .fetch import DEFAULT_USER_AGENT, FetchError, fetch_headers
from .grade import grade_below, grade_rank
from .report import SiteResult, render_json, render_summary, render_text, write_atomic


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="headscore",
        description=(
            "Grade a website's security headers — HSTS, CSP, framing, "
            "content-type, cookies and more — with an A+ to F score and "
            "copy-paste fixes."
        ),
    )
    parser.add_argument("url", nargs="?", help="URL or bare domain to grade")
    parser.add_argument(
        "--file", "-f", metavar="PATH",
        help="grade every URL in a file (one per line, # comments ignored)",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="print machine-readable JSON instead of the text report",
    )
    parser.add_argument(
        "--out", "-o", metavar="PATH",
        help="write the report to a file instead of stdout",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="allow --out to overwrite an existing file",
    )
    parser.add_argument(
        "--fail-below", metavar="GRADE",
        help="exit 1 if any site grades below this (e.g. --fail-below B)",
    )
    parser.add_argument(
        "--timeout", type=int, default=10, metavar="SECONDS",
        help="give up on a site after this many seconds (default 10)",
    )
    parser.add_argument(
        "--insecure", action="store_true",
        help="grade sites with broken or self-signed certificates anyway",
    )
    parser.add_argument(
        "--user-agent", metavar="STRING",
        help="send a custom User-Agent header",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}",
    )
    return parser


def read_url_file(path: str) -> list[str]:
    """One URL per line; blank lines and # comments are skipped. A
    missing file is a usage error, not a crash."""
    try:
        with open(path, encoding="utf-8") as handle:
            urls = [
                line.strip()
                for line in handle
                if line.strip() and not line.strip().startswith("#")
            ]
    except OSError as exc:
        raise FetchError(f"could not read URL file {path}: {exc.strerror}") from exc
    if not urls:
        raise FetchError(f"no URLs found in {path}")
    return urls


def grade_url(
    raw_url: str,
    timeout: int,
    user_agent: str | None,
    insecure: bool,
) -> SiteResult:
    fetched = fetch_headers(
        raw_url,
        timeout=timeout,
        user_agent=user_agent or DEFAULT_USER_AGENT,
        verify_tls=not insecure,
    )
    checks = [check(fetched.headers) for check in HEADER_CHECKS]
    checks.insert(
        0,
        check_https_redirect(fetched.url, fetched.final_url, fetched.redirect_chain),
    )
    return SiteResult(
        url=fetched.url,
        final_url=fetched.final_url,
        status=fetched.status,
        elapsed_ms=fetched.elapsed_ms,
        checks=checks,
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.fail_below is not None:
        try:
            grade_rank(args.fail_below)
        except ValueError as exc:
            print(f"headscore: {exc}", file=sys.stderr)
            return 2
    if args.timeout <= 0:
        print("headscore: --timeout must be a positive number of seconds", file=sys.stderr)
        return 2
    if args.url is None and args.file is None:
        print("headscore: give a URL or --file", file=sys.stderr)
        print("Try: headscore example.com", file=sys.stderr)
        return 2
    if args.url is not None and args.file is not None:
        print("headscore: give a URL or --file, not both", file=sys.stderr)
        return 2
    if args.out and os.path.exists(args.out) and not args.force:
        print(
            f"headscore: {args.out} already exists — refusing to overwrite it "
            "(use --force to overwrite)",
            file=sys.stderr,
        )
        return 2

    try:
        urls = read_url_file(args.file) if args.file else [args.url]
    except FetchError as exc:
        print(f"headscore: {exc}", file=sys.stderr)
        return 2

    results: list[SiteResult] = []
    failed = False
    for raw_url in urls:
        try:
            results.append(
                grade_url(raw_url, args.timeout, args.user_agent, args.insecure)
            )
        except FetchError as exc:
            print(f"headscore: {exc}", file=sys.stderr)
            failed = True

    if not results:
        return 1  # nothing graded at all

    if args.json:
        output = render_json(results)
    elif len(results) == 1:
        output = render_text(results[0])
    else:
        output = render_summary(results) + "\n\n" + "\n\n".join(
            render_text(r) for r in results
        )

    if args.out:
        try:
            write_atomic(args.out, output + "\n")
        except OSError as exc:
            print(f"headscore: could not write {args.out}: {exc.strerror}", file=sys.stderr)
            return 2
    else:
        print(output)

    if args.fail_below is not None:
        if any(grade_below(r.grade, args.fail_below) for r in results):
            return 1
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
