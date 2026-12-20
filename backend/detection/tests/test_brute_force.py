from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from backend.detection.rules.brute_force import (
    BruteForceConfig,
    BruteForceRule,
)


def make_event(
    event_id,
    minutes,
    source_ip="192.168.1.10",
    username="admin",
    event_type="failed_login",
):
    return SimpleNamespace(
        id=event_id,
        event_type=event_type,
        host="test-host",
        severity="medium",
        source_ip=source_ip,
        destination_ip=None,
        username=username,
        raw_log="test authentication event",
        event_metadata={},
        timestamp=datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        + timedelta(minutes=minutes),
    )


def test_detects_five_failed_logins():
    events = [make_event(i, i - 1) for i in range(1, 6)]

    results = BruteForceRule().evaluate(events)

    assert len(results) == 1
    assert results[0].risk_score == 85
    assert results[0].severity == "high"
    assert results[0].event_ids == (1, 2, 3, 4, 5)
    assert results[0].mitre_technique == "T1110"


def test_does_not_detect_below_threshold():
    events = [make_event(i, i - 1) for i in range(1, 5)]

    results = BruteForceRule().evaluate(events)

    assert results == []


def test_does_not_detect_outside_time_window():
    events = [
        make_event(1, 0),
        make_event(2, 1),
        make_event(3, 2),
        make_event(4, 3),
        make_event(5, 6),
    ]

    results = BruteForceRule().evaluate(events)

    assert results == []


def test_groups_by_source_ip_and_username():
    events = [
        make_event(1, 0, source_ip="192.168.1.10"),
        make_event(2, 1, source_ip="192.168.1.10"),
        make_event(3, 2, source_ip="192.168.1.20"),
        make_event(4, 3, source_ip="192.168.1.20"),
        make_event(5, 4, source_ip="192.168.1.30"),
    ]

    results = BruteForceRule().evaluate(events)

    assert results == []


def test_ignores_successful_logins():
    events = [
        make_event(i, i - 1, event_type="successful_login")
        for i in range(1, 6)
    ]

    results = BruteForceRule().evaluate(events)

    assert results == []


def test_ignores_events_without_username():
    events = [
        make_event(i, i - 1, username=None)
        for i in range(1, 6)
    ]

    results = BruteForceRule().evaluate(events)

    assert results == []


def test_ignores_events_without_source_ip():
    events = [
        make_event(i, i - 1, source_ip=None)
        for i in range(1, 6)
    ]

    results = BruteForceRule().evaluate(events)

    assert results == []


def test_custom_threshold():
    config = BruteForceConfig(threshold=3, window_minutes=5)
    rule = BruteForceRule(config=config)

    events = [make_event(i, i - 1) for i in range(1, 4)]

    results = rule.evaluate(events)

    assert len(results) == 1
    assert results[0].evidence["failed_attempts"] == 3


def test_invalid_configuration():
    with pytest.raises(ValueError):
        BruteForceConfig(threshold=1)


def test_disabled_rule():
    rule = BruteForceRule(enabled=False)

    events = [make_event(i, i - 1) for i in range(1, 6)]

    # evaluate() itself evaluates supplied events;
    # DetectionEngine is responsible for skipping disabled rules.
    assert rule.enabled is False