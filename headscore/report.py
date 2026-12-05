"""Turning results into output: the human-readable report and the
machine-readable JSON. Both renderers work from the same plain dicts,
so --json and the text report can never disagree about a grade.
"""

from __future__ import annotations

import json
import os
import tempfile

from .checks import CheckResult
from .grade import grade_for, total_score

MARK = {"pass": "✓", "warn": "!", "fail": "✗", "info": "i"}


class SiteResult:
    """Everything headscore knows about one URL after grading it."""

    def __init__(
        self,
        url: str,
        final_url: str,
        status: int,
        elapsed_ms: int,
        checks: list[CheckResult],
    ) -> None:
        self.url = url
        self.final_url = final_url
        self.status = status
        self.elapsed_ms = elapsed_ms
        self.checks = checks
        self.score = total_score(checks)
        self.grade = grade_for(self.score)

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "status": self.status,
            "elapsed_ms": self.elapsed_ms,
            "score": self.score,
            "grade": self.grade,
            "checks": [
                {
                    "id": c.id,
                    "title": c.title,
                    "weight": c.weight,
                    "score": c.score,
                    "verdict": c.verdict,
                    "detail": c.detail,
                    "fix": c.fix,
                }
                for c in self.checks
            ],
        }


def render_text(result: SiteResult) -> str:
    """The report you see in the terminal."""
    lines = [
        f"headscore — {result.url}",
        f"Grade: {result.grade} ({result.score}/100)   "
        f"HTTP {result.status} in {result.elapsed_ms} ms",
        "",
    ]
    width = max(len(c.title) for c in result.checks)
    for c in result.checks:
        if c.weight == 0:
            points = "info"
        else:
            points = f"{c.score}/{c.weight}"
        lines.append(
            f"{MARK[c.verdict]} {c.title:<{width}}  {points:>6}  {c.detail}"
        )
    fixes = [(c.title, c.fix) for c in result.checks if c.fix and c.verdict in ("warn", "fail")]
    if fixes:
        lines.append("")
        lines.append("Fixes (paste into your server config):")
        for _title, fix in fixes:
            lines.append(f"  {fix}")
    return "\n".join(lines)


def render_summary(results: list[SiteResult]) -> str:
    """One-line-per-site table for --file runs."""
    lines = ["URL".ljust(40) + "Grade  Score"]
    for r in results:
        lines.append(f"{r.url[:40]:<40} {r.grade:<6} {r.score}/100")
    return "\n".join(lines)


def render_json(results: list[SiteResult]) -> str:
    return json.dumps(
        [r.to_dict() for r in results] if len(results) > 1 else results[0].to_dict(),
        indent=2,
    )


def write_atomic(path: str, content: str) -> None:
    """Write via a temp file in the same directory, then rename — a
    crash mid-write can never leave a half-written report behind."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".headscore-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
