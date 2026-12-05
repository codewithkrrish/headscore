"""CLI end-to-end tests. The network is faked by monkeypatching
grade_url's fetch, except for the --file happy path which uses the
real local server from test_fetch — no, simpler: everything here runs
against a stubbed fetch so the suite stays fast and offline."""

import json

import pytest

from headscore import cli
from headscore.report import SiteResult
from headscore.checks import CheckResult


def _fake_result(url="https://example.com", score=82):
    checks = [
        CheckResult(id="hsts", title="Strict-Transport-Security", weight=15,
                    score=15, verdict="pass", detail="max-age=31536000"),
        CheckResult(id="csp", title="Content-Security-Policy", weight=20,
                    score=score - 15, verdict="warn", detail="weak policy",
                    fix="Content-Security-Policy: default-src 'self'"),
    ]
    return SiteResult(url=url, final_url=url, status=200, elapsed_ms=12, checks=checks)


@pytest.fixture(autouse=True)
def stub_fetch(monkeypatch):
    monkeypatch.setattr(cli, "grade_url", lambda *a, **k: _fake_result())


def test_single_url_prints_grade(capsys):
    assert cli.main(["example.com"]) == 0
    out = capsys.readouterr().out
    assert "Grade: B (82/100)" in out
    assert "Strict-Transport-Security" in out
    assert "Fixes" in out


def test_json_output_parses(capsys):
    assert cli.main(["example.com", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["grade"] == "B" and data["score"] == 82
    assert data["checks"][0]["id"] == "hsts"


def test_fail_below_passes_when_grade_is_good(capsys):
    assert cli.main(["example.com", "--fail-below", "C"]) == 0


def test_fail_below_fails_when_grade_is_worse(capsys):
    assert cli.main(["example.com", "--fail-below", "A"]) == 1


def test_fail_below_unknown_grade_is_usage_error(capsys):
    assert cli.main(["example.com", "--fail-below", "Z"]) == 2
    assert "unknown grade" in capsys.readouterr().err


def test_no_url_is_usage_error(capsys):
    assert cli.main([]) == 2


def test_url_and_file_together_is_usage_error(capsys):
    assert cli.main(["example.com", "--file", "urls.txt"]) == 2


def test_missing_url_file_is_usage_error(capsys):
    assert cli.main(["--file", "/nonexistent/urls.txt"]) == 2


def test_empty_url_file_is_usage_error(tmp_path, capsys):
    path = tmp_path / "empty.txt"
    path.write_text("# only a comment\n\n")
    assert cli.main(["--file", str(path)]) == 2


def test_file_with_comments_and_blank_lines(tmp_path, capsys):
    path = tmp_path / "urls.txt"
    path.write_text("# my sites\n\nexample.com\n# skip me\nfoo.example\n")
    assert cli.main(["--file", str(path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert isinstance(data, list) and len(data) == 2


def test_out_file_written_atomically(tmp_path, capsys):
    out = tmp_path / "report.txt"
    assert cli.main(["example.com", "--out", str(out)]) == 0
    assert "Grade: B" in out.read_text()
    assert not list(tmp_path.glob(".headscore-*.tmp"))  # no temp leftovers


def test_out_refuses_to_overwrite_without_force(tmp_path, capsys):
    out = tmp_path / "report.txt"
    out.write_text("previous report")
    assert cli.main(["example.com", "--out", str(out)]) == 2
    assert out.read_text() == "previous report"  # untouched
    assert cli.main(["example.com", "--out", str(out), "--force"]) == 0
    assert "Grade: B" in out.read_text()


def test_unfetchable_url_exits_1(monkeypatch, capsys):
    def boom(*a, **k):
        from headscore.fetch import FetchError
        raise FetchError("could not reach https://down.example")
    monkeypatch.setattr(cli, "grade_url", boom)
    assert cli.main(["down.example"]) == 1
    assert "could not reach" in capsys.readouterr().err


def test_bad_timeout_is_usage_error(capsys):
    assert cli.main(["example.com", "--timeout", "0"]) == 2
