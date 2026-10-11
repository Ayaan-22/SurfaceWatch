from collections import Counter


SEVERITY_WEIGHTS = {
    "info": 1,
    "low": 2,
    "medium": 4,
    "high": 8,
    "critical": 16,
}

# A finding collection cannot be classified above its highest recognized
# severity. Volume still matters inside that severity band, but its influence is
# logarithmic and capped so duplicate observations cannot dominate the score.
SEVERITY_SCORE_BANDS = {
    "info": (0, 5),
    "low": (5, 20),
    "medium": (25, 50),
    "high": (55, 75),
    "critical": (80, 100),
}

MAX_COUNT_PER_SEVERITY = 1_024
VOLUME_STEP = 2


def risk_level(score: int) -> str:
    if score <= 20:
        return "low"
    if score <= 50:
        return "medium"
    if score <= 75:
        return "high"
    return "critical"


def calculate_risk_score(severities: list[str]) -> tuple[int, str, dict[str, int]]:
    """Return a calibrated score, level, and normalized severity counts.

    The highest recognized finding severity selects the score band. Finding
    volume contributes in powers-of-two steps within that band, which gives a
    useful increase for several independent observations without allowing a
    large duplicate set of low or medium findings to become high or critical.
    Unknown severities remain visible in ``counts`` but do not affect risk.
    """

    counts = Counter(severity.strip().lower() for severity in severities)
    known_severities = [severity for severity in SEVERITY_WEIGHTS if counts[severity] > 0]
    normalized_counts = {severity: counts[severity] for severity in sorted(counts)}

    if not known_severities:
        return 0, "low", normalized_counts

    highest_severity = max(known_severities, key=SEVERITY_WEIGHTS.get)
    band_floor, band_ceiling = SEVERITY_SCORE_BANDS[highest_severity]

    weighted_volume = sum(
        SEVERITY_WEIGHTS[severity] * min(counts[severity], MAX_COUNT_PER_SEVERITY)
        for severity in known_severities
    )
    volume_bonus = weighted_volume.bit_length() * VOLUME_STEP
    score = min(band_ceiling, band_floor + volume_bonus)

    return score, risk_level(score), normalized_counts
