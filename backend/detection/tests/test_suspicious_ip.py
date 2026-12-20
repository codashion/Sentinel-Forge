
from datetime import datetime, timezone

import pytest

from backend.detection.rules.suspicious_ip import (
    SuspiciousIPConfig,
    SuspiciousIPRule,
)


class MockEvent:
    def __init__(
        self,
        event_id=1,
        source_ip="192.168.1.10",
        username="admin",
        event_type="failed_login",
        timestamp=None,
        host="test-host",
    ):
        self.id = event_id
        self.source_ip = source_ip
        self.username = username
        self.event_type = event_type
        self.timestamp = timestamp or datetime.now(timezone.utc)
        self.host = host
        self.severity = "medium"
        self.destination_ip = None
        self.raw_log = "Test event"
        self.event_metadata = {}


def make_rule():
    config = SuspiciousIPConfig(
        suspicious_ips=("192.168.1.10", "2001:db8::1")
    )
    return SuspiciousIPRule(config=config)


def test_detects_configured_ipv4():
    rule = make_rule()
    event = MockEvent(source_ip="192.168.1.10")

    results = rule.evaluate([event])

    assert len(results) == 1
    assert results[0].source_ip == "192.168.1.10"
    assert results[0].rule_id == "SUSPICIOUS_IP_001"


def test_detects_configured_ipv6():
    rule = make_rule()
    event = MockEvent(source_ip="2001:db8::1")

    results = rule.evaluate([event])

    assert len(results) == 1
    assert results[0].source_ip == "2001:db8::1"


def test_ignores_unconfigured_ip():
    rule = make_rule()
    event = MockEvent(source_ip="192.168.1.50")

    assert rule.evaluate([event]) == []


def test_ignores_missing_source_ip():
    rule = make_rule()
    event = MockEvent(source_ip=None)

    assert rule.evaluate([event]) == []


def test_ignores_invalid_source_ip():
    rule = make_rule()
    event = MockEvent(source_ip="invalid-ip")

    assert rule.evaluate([event]) == []


def test_ignores_event_without_id():
    rule = make_rule()
    event = MockEvent(event_id=None)

    assert rule.evaluate([event]) == []


def test_ignores_naive_timestamp():
    rule = make_rule()
    event = MockEvent(
        timestamp=datetime(2026, 12, 19, 10, 30)
    )

    assert rule.evaluate([event]) == []


def test_disabled_rule_returns_no_results():
    rule = SuspiciousIPRule(
        config=SuspiciousIPConfig(
            suspicious_ips=("192.168.1.10",)
        ),
        enabled=False,
    )

    event = MockEvent()

    assert rule.evaluate([event]) == []


def test_invalid_ip_configuration():
    with pytest.raises(ValueError):
        SuspiciousIPConfig(
            suspicious_ips=("not-an-ip",)
        )


def test_empty_ip_configuration():
    with pytest.raises(ValueError):
        SuspiciousIPConfig(suspicious_ips=())


def test_invalid_risk_score():
    with pytest.raises(ValueError):
        SuspiciousIPConfig(
            suspicious_ips=("192.168.1.10",),
            risk_score=101,
        )


def test_detection_contains_explainable_evidence():
    rule = make_rule()
    event = MockEvent(
        event_id=42,
        source_ip="192.168.1.10",
        event_type="failed_login",
    )

    results = rule.evaluate([event])

    assert len(results) == 1
    assert results[0].event_ids == (42,)
    assert results[0].evidence["matched_ip"] == "192.168.1.10"
    assert results[0].evidence["configured_indicator"] is True
