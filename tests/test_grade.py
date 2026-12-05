"""Tests for scoring and grade bands."""

import pytest

from headscore.checks import CheckResult
from headscore.grade import grade_below, grade_for, grade_rank, total_score


def _result(score: int, weight: int = 10) -> CheckResult:
    return CheckResult(
        id="x", title="X", weight=weight, score=score, verdict="pass", detail=""
    )


@pytest.mark.parametrize(
    "score,expected",
    [(100, "A+"), (95, "A+"), (94, "A"), (90, "A"), (89, "B"), (80, "B"),
     (79, "C"), (70, "C"), (69, "D"), (60, "D"), (59, "F"), (0, "F")],
)
def test_grade_bands(score, expected):
    assert grade_for(score) == expected


def test_total_score_sums_weights():
    assert total_score([_result(10), _result(5), _result(0)]) == 15


def test_grade_below_comparison():
    assert grade_below("B", "A") is True
    assert grade_below("A", "A") is False
    assert grade_below("A+", "A") is False
    assert grade_below("F", "D") is True


def test_unknown_grade_is_an_error():
    with pytest.raises(ValueError):
        grade_rank("Z")
