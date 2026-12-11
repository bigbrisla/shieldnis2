import pytest

from app.models.enums import Severity as S
from app.services.scoring import compute_score, score_band, severity_counts


@pytest.mark.parametrize(
    ("severities", "expected"),
    [
        ([], 100),
        ([S.INFO] * 10, 100),
        ([S.LOW], 98),
        ([S.MEDIUM, S.MEDIUM], 90),
        ([S.HIGH], 79),  # 88 capped at 79
        ([S.HIGH, S.HIGH], 76),
        ([S.CRITICAL], 49),  # 75 capped at 49
        ([S.CRITICAL] * 5, 0),
        ([S.CRITICAL, S.HIGH, S.MEDIUM, S.LOW], 49),
        ([S.LOW] * 60, 0),
    ],
)
def test_compute_score(severities: list[S], expected: int) -> None:
    assert compute_score(severities) == expected


def test_score_is_order_independent() -> None:
    items = [S.HIGH, S.LOW, S.MEDIUM, S.INFO]
    assert compute_score(items) == compute_score(list(reversed(items)))


def test_severity_counts_contains_all_levels() -> None:
    assert severity_counts(["high", "high", "info"]) == {
        "critical": 0,
        "high": 2,
        "medium": 0,
        "low": 0,
        "info": 1,
    }


@pytest.mark.parametrize(("score", "band"), [(0, "red"), (49, "red"), (50, "amber"), (80, "green")])
def test_score_band(score: int, band: str) -> None:
    assert score_band(score)[0] == band
