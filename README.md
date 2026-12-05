# headscore

Grade a website's security headers, A+ to F. One command, no setup, no
account, no API key — just the headers your server actually sends back.

I kept running into the same problem: I'd ship a site, forget half the
security headers, and only find out months later when something broke or
someone pointed it out. The existing checkers all wanted me to paste a URL
into a web form. I wanted it in my terminal, in CI, on a list of fifty
domains at once. So I wrote this.

```console
$ headscore example.com
headscore — https://example.com
Grade: F (22/100)   HTTP 200 in 585 ms

✓ HTTPS redirect                 15/15  served over HTTPS directly
✗ Strict-Transport-Security       0/15  header missing — browsers will happily talk plain HTTP
✗ Content-Security-Policy         0/20  header missing — any injected script runs
✗ X-Frame-Options                 0/10  header missing — the page can be framed by anyone
✗ X-Content-Type-Options          0/10  header missing — browsers may sniff content types
! Referrer-Policy                  2/5  header missing (browsers fall back to strict-origin-when-cross-origin)
! Permissions-Policy               0/5  header missing — camera, mic and geolocation stay available to the page
! Cross-Origin-Opener-Policy       0/5  header missing — the page shares a browsing context with cross-origin openers
! Cross-Origin-Embedder-Policy     0/5  header missing — needed together with COOP for full cross-origin isolation
! Cross-Origin-Resource-Policy     0/5  header missing — other origins can load this site's resources
✓ Cookie flags                     5/5  no cookies set — nothing to flag
i Version leak                    info  reveals server: cloudflare

Fixes (paste into your server config):
  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'
  X-Frame-Options: DENY   (or SAMEORIGIN if you frame yourself)
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Embedder-Policy: require-corp
  Cross-Origin-Resource-Policy: same-origin
```

And a site that mostly has its act together:

```console
$ headscore github.com
headscore — https://github.com
Grade: C (76/100)   HTTP 200 in 924 ms

✓ HTTPS redirect                 15/15  served over HTTPS directly
✓ Strict-Transport-Security      15/15  max-age=31536000, includeSubDomains set
! Content-Security-Policy        18/20  no object-src 'none'
✓ X-Frame-Options                10/10  set to DENY
✓ X-Content-Type-Options         10/10  nosniff — browsers won't guess content types
✓ Referrer-Policy                  5/5  set to strict-origin-when-cross-origin
! Permissions-Policy               0/5  header missing
! Cross-Origin-Opener-Policy       0/5  header missing
! Cross-Origin-Embedder-Policy     0/5  header missing
! Cross-Origin-Resource-Policy     0/5  header missing
! Cookie flags                     3/5  _octo: missing HttpOnly
i Version leak                    info  reveals server: github.com
```

Yes, even GitHub only gets a C — the COOP/COEP/CORP trio is worth 15 points
and most sites, including big ones, don't send them. An A+ is genuinely
hard, which is the point: the grade should mean something.

## Install

Zero dependencies, Python 3.9+.

```console
pip install git+https://github.com/codewithkrrish/headscore.git
```

Or clone it and run it straight from the source tree:

```console
git clone https://github.com/codewithkrrish/headscore.git
cd headscore
python -m headscore example.com
```

## Usage

```console
headscore example.com                  # grade one site (https:// assumed)
headscore http://example.com         # http:// stays http:// — and gets marked down for it
headscore example.com --json           # machine-readable JSON on stdout
headscore --file urls.txt              # grade every URL in a file, one per line
headscore example.com --out report.txt # write the report to a file
headscore example.com --fail-below B   # exit 1 unless the grade is B or better
headscore example.com --insecure       # grade a site with a broken/self-signed cert
headscore example.com --timeout 5      # give up after 5 seconds
```

`--file` takes one URL per line, skips blank lines and `#` comments, and
prints a summary table followed by the full report for each site. A URL
that can't be fetched is reported on stderr and the rest still get graded.

`--out` refuses to overwrite an existing file unless you pass `--force`,
and reports are written atomically (temp file + rename), so a crash can't
leave a half-written report behind.

## What it checks

| Check | Points | What earns full marks |
| --- | --- | --- |
| HTTPS redirect | 15 | ends on HTTPS (directly, or via redirect from HTTP) |
| Content-Security-Policy | 20 | `default-src` set, no `unsafe-inline`/`unsafe-eval`, no wildcards, `object-src 'none'`, `base-uri` set |
| Strict-Transport-Security | 15 | `max-age` of a year or more, with `includeSubDomains` |
| X-Frame-Options | 10 | `DENY` or `SAMEORIGIN` (a CSP `frame-ancestors` counts too) |
| X-Content-Type-Options | 10 | `nosniff` |
| Referrer-Policy | 5 | `strict-origin-when-cross-origin` or stricter |
| Permissions-Policy | 5 | present |
| Cross-Origin-Opener-Policy | 5 | `same-origin` |
| Cross-Origin-Embedder-Policy | 5 | `require-corp` |
| Cross-Origin-Resource-Policy | 5 | `same-origin` or `same-site` |
| Cookie flags | 5 | every cookie has `Secure`, `HttpOnly` and `SameSite` |
| Version leak | — | info only — `Server` / `X-Powered-By` doesn't change the grade |

Grades: **A+** 95+, **A** 90+, **B** 80+, **C** 70+, **D** 60+, **F** below 60.

## Use it in CI

Fail the build when your site's headers slip. Exit code 1 means a grade
below the threshold (or a URL that couldn't be fetched at all).

```yaml
# .github/workflows/headers.yml
- name: Grade security headers
  run: |
    pip install git+https://github.com/codewithkrrish/headscore.git
    headscore https://my-site.com --fail-below B
```

```console
$ headscore example.com --fail-below B; echo $?
headscore: ... (full report)
1
```

## How the scoring works, honestly

A few judgement calls worth knowing about:

- **No CSP and no HSTS caps you at a C.** Those two headers do most of
  the real work against XSS and downgrade attacks, so a site without them
  shouldn't be able to score well by collecting the easy five-pointers.
- **A missing Referrer-Policy only costs 3 of 5 points.** Browsers already
  default to `strict-origin-when-cross-origin`, so the header mostly just
  makes the behaviour explicit.
- **Cookie flags are a light audit, not a deep one.** It checks `Secure`,
  `HttpOnly` and `SameSite` on every `Set-Cookie` header. It doesn't know
  which cookies your JavaScript legitimately needs to read (GitHub's
  `_octo` cookie loses points here on purpose — it's read by JS, so it
  can't be `HttpOnly`).
- **The version leak never changes the grade.** Knowing your server runs
  nginx doesn't make you insecure by itself; it's just useful to know.
- **It grades what the server sends to this request.** Headers that vary
  by path, user-agent or login state are graded as seen on `/`. If your
  app sends different headers on other routes, grade those URLs too.

## Limitations

- This is a headers grader, not a full security audit. It doesn't test
  your TLS version or cipher suites, doesn't look at your certificate
  expiry, and doesn't crawl your site for vulnerabilities. A site can
  score A+ here and still be insecure in a dozen other ways.
- CSP grading is heuristic: it checks for the common dangerous patterns
  (`unsafe-inline`, `unsafe-eval`, wildcards, missing `default-src`) but
  doesn't simulate whether a specific payload would actually execute.
- It fetches with a plain GET and never reads the body, so headers that
  only appear on POST responses or after JavaScript runs won't be seen.
- Only grade sites you own or have permission to test. A GET request is
  harmless, but hammering someone else's server with a URL list isn't
  polite — the default timeout and one-request-per-URL keep it light.

## Project structure

```
headscore/
  headscore/
    __init__.py    version
    __main__.py    python -m headscore entry point
    cli.py         argument parsing, exit codes, --out handling
    fetch.py       GET + manual redirect following, TLS errors as FetchError
    checks.py      the twelve header checks, each pure and testable
    grade.py       score -> letter grade, --fail-below comparison
    report.py      text + JSON rendering, atomic file writes
  tests/
    test_checks.py   every check's pass/fail/edge cases
    test_grade.py    grade bands and threshold comparison
    test_fetch.py    real local HTTP server: redirects, errors, timeouts
    test_cli.py      end-to-end CLI: flags, --file, --json, --out, exit codes
```

Run the tests with `pytest` (68 tests, no network needed — the fetcher
tests spin up a local server).

## License

MIT — see [LICENSE](LICENSE).

## Author

Krrish — [github.com/codewithkrrish](https://github.com/codewithkrrish)
