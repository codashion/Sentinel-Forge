from datetime import datetime, timezone

import pytest

from backend.detection.contracts import DetectionResult


def create_result(**overrides):
    data = {
        "rule_id": "BRUTE_FORCE_001",
        "rule_name": "Brute Force Login Detection",
        "title": "Multiple failed login attempts",
        "description": "Repeated failed login attempts detected.",
        "severity": "high",
        "risk_score": 85,
        "source_ip": "192.168.1.10",
        "username": "test_user",
        "host": "test-host",
        "first_seen": datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc),
        "last_seen": datetime(2026, 12, 20, 10, 4, tzinfo=timezone.utc),
        "event_ids": (1, 2, 3, 4, 5),
        "evidence": {"failed_attempts": 5},
        "mitre_technique": "T1110",
    }
    data.update(overrides)
    return DetectionResult(**data)


def test_valid_detection_result():
    result = create_result()

    assert result.rule_id == "BRUTE_FORCE_001"
    assert result.risk_score == 85
    assert result.event_ids == (1, 2, 3, 4, 5)


@pytest.mark.parametrize("risk_score", [-1, 101])
def test_invalid_risk_score(risk_score):
    with pytest.raises(ValueError, match="risk_score"):
        create_result(risk_score=risk_score)


def test_empty_rule_id_is_rejected():
    with pytest.raises(ValueError, match="rule_id"):
        create_result(rule_id="")


def test_invalid_severity_is_rejected():
    with pytest.raises(ValueError, match="severity"):
        create_result(severity="extreme")


def test_duplicate_event_ids_are_rejected():
    with pytest.raises(ValueError, match="duplicates"):
        create_result(event_ids=(1, 2, 2))


def test_naive_timestamp_is_rejected():
    with pytest.raises(ValueError, match="timezone-aware"):
        create_result(
            first_seen=datetime(2026, 12, 20, 10, 0)
        )


def test_first_seen_cannot_be_after_last_seen():
    with pytest.raises(ValueError, match="first_seen"):
        create_result(
            first_seen=datetime(2026, 12, 20, 10, 5, tzinfo=timezone.utc),
            last_seen=datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc),
        )