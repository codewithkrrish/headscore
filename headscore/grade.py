"""Scoring: add up the check scores, map the total to a letter grade.

The bands are deliberately strict — a site with no CSP and no HSTS
cannot score above a C, because those two headers do most of the work.
"""

from __future__ import annotations

from .checks import CheckResult

#: (minimum score, grade), highest first.
GRADE_BANDS: tuple[tuple[int, str], ...] = (
    (95, "A+"),
    (90, "A"),
    (80, "B"),
    (70, "C"),
    (60, "D"),
    (0, "F"),
)

GRADE_ORDER = ["F", "D", "C", "B", "A", "A+"]


def grade_for(score: int) -> str:
    """Letter grade for a 0-100 score."""
    for minimum, grade in GRADE_BANDS:
        if score >= minimum:
            return grade
    return "F"  # unreachable, but mypy likes a fallback


def grade_rank(grade: str) -> int:
    """Numeric rank so --fail-below can compare grades. Unknown grades
    raise ValueError — the CLI turns that into a usage error."""
    clean = grade.strip().upper()
    if clean not in GRADE_ORDER:
        raise ValueError(
            f"unknown grade {grade!r} — use one of {', '.join(GRADE_ORDER)}"
        )
    return GRADE_ORDER.index(clean)


def total_score(checks: list[CheckResult]) -> int:
    """Sum of earned points. Weights add up to 100, so the total is
    already a percentage."""
    return sum(c.score for c in checks)


def grade_below(grade: str, threshold: str) -> bool:
    """True when `grade` is worse than `threshold` (for --fail-below)."""
    return grade_rank(grade) < grade_rank(threshold)
