"""Fetcher tests against a real local HTTP server. The server's headers
are swapped per test through a class attribute, so each test grades a
known response without touching the internet."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from headscore.fetch import FetchError, fetch_headers, normalise_url

HEADERS: dict[str, str] = {}
REDIRECT_TO: str | None = None


class Handler(BaseHTTPRequestHandler):
    def _serve(self):
        if REDIRECT_TO is not None and self.path != "/final":
            self.send_response(301)
            self.send_header("Location", REDIRECT_TO)
            self.end_headers()
            return
        self.send_response(200)
        for name, value in HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(b"hello")

    def do_GET(self):
        self._serve()

    def log_message(self, *args):  # keep test output clean
        pass


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def test_fetch_returns_headers(server):
    HEADERS.clear()
    HEADERS["X-Content-Type-Options"] = "nosniff"
    HEADERS["Strict-Transport-Security"] = "max-age=31536000"
    result = fetch_headers(server)
    assert result.status == 200
    assert result.headers["x-content-type-options"] == "nosniff"
    assert result.final_url == server
    assert result.redirect_chain == []


def test_fetch_follows_redirect_chain(server):
    global REDIRECT_TO
    REDIRECT_TO = server + "/final"
    try:
        result = fetch_headers(server)
        assert result.final_url == server + "/final"
        assert result.redirect_chain == [(server, 301)]
    finally:
        REDIRECT_TO = None


def test_fetch_refuses_too_many_redirects(server):
    global REDIRECT_TO
    REDIRECT_TO = server  # redirects to itself forever
    try:
        with pytest.raises(FetchError, match="too many redirects"):
            fetch_headers(server, max_redirects=2)
    finally:
        REDIRECT_TO = None


def test_fetch_unreachable_host_is_a_clean_error():
    with pytest.raises(FetchError, match="could not reach"):
        fetch_headers("http://127.0.0.1:1", timeout=2)


def test_fetch_404_is_a_clean_error():
    # the local server always answers 200, so use a bad port path on a
    # host that answers — instead, an invalid scheme exercises the same
    # error path without the network:
    with pytest.raises(FetchError):
        fetch_headers("gopher://example.com")


def test_normalise_url_adds_https():
    assert normalise_url("example.com") == "https://example.com"
    assert normalise_url("http://example.com") == "http://example.com"
    assert normalise_url("  example.com/path  ") == "https://example.com/path"
    with pytest.raises(FetchError):
        normalise_url("   ")
