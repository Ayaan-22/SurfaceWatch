from app.scanner.risk_engine import calculate_risk_score


def test_no_findings_has_zero_low_risk() -> None:
    assert calculate_risk_score([]) == (0, "low", {})


def test_many_low_findings_remain_low() -> None:
    score, level, counts = calculate_risk_score(["low"] * 10_000)

    assert score == 20
    assert level == "low"
    assert counts == {"low": 10_000}


def test_many_medium_findings_cannot_become_high_or_critical() -> None:
    score, level, counts = calculate_risk_score(["medium"] * 10_000 + ["low"] * 10_000)

    assert score == 50
    assert level == "medium"
    assert counts == {"low": 10_000, "medium": 10_000}


def test_high_finding_sets_high_risk_band() -> None:
    score, level, counts = calculate_risk_score(["high"])

    assert score == 63
    assert level == "high"
    assert counts == {"high": 1}


def test_critical_finding_sets_critical_risk_band() -> None:
    score, level, counts = calculate_risk_score(["critical"])

    assert score == 90
    assert level == "critical"
    assert counts == {"critical": 1}


def test_duplicate_volume_saturates_deterministically() -> None:
    saturated = calculate_risk_score(["low"] * 10_000)
    extremely_duplicated = calculate_risk_score(["LOW"] * 1_000_000)

    assert saturated[:2] == (20, "low")
    assert extremely_duplicated[:2] == saturated[:2]
    assert extremely_duplicated[2] == {"low": 1_000_000}


def test_mixed_findings_use_highest_severity_and_normalize_names() -> None:
    score, level, _ = calculate_risk_score(["medium", "medium", "low"])

    assert score == 33
    assert level == "medium"
