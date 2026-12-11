"""Deterministic NIS2 Readiness Score (0-100)."""

from collections import Counter
from collections.abc import Iterable

from app.models.enums import SEVERITY_ORDER, Severity

PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 12,
    Severity.MEDIUM: 5,
    Severity.LOW: 2,
    Severity.INFO: 0,
}
CAP_IF_CRITICAL = 49
CAP_IF_HIGH = 79


def severity_counts(severities: Iterable[Severity | str]) -> dict[str, int]:
    counter = Counter(Severity(s) for s in severities)
    return {s.value: counter.get(s, 0) for s in SEVERITY_ORDER}


def compute_score(severities: Iterable[Severity | str]) -> int:
    counts = severity_counts(severities)
    penalty = sum(PENALTIES[Severity(s)] * n for s, n in counts.items())
    score = max(0, 100 - penalty)
    if counts[Severity.CRITICAL]:
        score = min(score, CAP_IF_CRITICAL)
    elif counts[Severity.HIGH]:
        score = min(score, CAP_IF_HIGH)
    return score


def score_band(score: int) -> tuple[str, str]:
    """Return (band_key, Italian label)."""
    if score < 50:
        return "red", "Non conforme"
    if score < 80:
        return "amber", "Parzialmente pronto"
    return "green", "Buona readiness"
