
from datetime import datetime, timezone

import pytest

from backend.detection.rules.privilege_activity import (
    PrivilegeActivityConfig,
    PrivilegeActivityRule,
)


class MockEvent:
    def __init__(
        self,
        event_id=1,
        event_type="privilege_assignment",
        username="admin",
        source_ip="192.168.1.10",
        host="DESKTOP-TEST",
        timestamp=None,
        event_metadata=None,
    ):
        self.id = event_id
        self.event_type = event_type
        self.username = username
        self.source_ip = source_ip
        self.destination_ip = None
        self.host = host
        self.severity = "high"
        self.raw_log = "synthetic Windows security event"
        self.timestamp = timestamp or datetime.now(timezone.utc)
        self.event_metadata = event_metadata or {}


@pytest.mark.parametrize(
    "event_type",
    [
        "privilege_assignment",
        "account_created",
        "group_membership_changed",
    ],
)
def test_detects_privilege_events(event_type):
    rule = PrivilegeActivityRule()
    event = MockEvent(event_type=event_type)

    results = rule.evaluate([event])

    assert len(results) == 1
    assert results[0].event_ids == (event.id,)
    assert results[0].severity == "high"
    assert 0 <= results[0].risk_score <= 100


def test_disabled_rule_returns_no_results():
    rule = PrivilegeActivityRule(enabled=False)

    results = rule.evaluate([
        MockEvent(event_type="privilege_assignment")
    ])

    assert results == []


def test_ignores_unrelated_events():
    rule = PrivilegeActivityRule()

    results = rule.evaluate([
        MockEvent(event_type="successful_login")
    ])

    assert results == []


def test_ignores_missing_event_id():
    rule = PrivilegeActivityRule()

    results = rule.evaluate([
        MockEvent(event_id=None)
    ])

    assert results == []


def test_ignores_naive_timestamp():
    rule = PrivilegeActivityRule()

    event = MockEvent(
        timestamp=datetime(2026, 12, 17, 10, 30, 0)
    )

    results = rule.evaluate([event])

    assert results == []


def test_preserves_investigation_evidence():
    rule = PrivilegeActivityRule()

    event = MockEvent(
        event_type="group_membership_changed",
        event_metadata={
            "event_id": "4728",
            "subject_username": "administrator",
            "target_username": "Domain Admins",
            "member_name": "user1",
            "group_name": "Domain Admins",
        },
    )

    results = rule.evaluate([event])

    assert len(results) == 1

    evidence = results[0].evidence

    assert evidence["event_id"] == "4728"
    assert evidence["subject_username"] == "administrator"
    assert evidence["member_name"] == "user1"
    assert evidence["group_name"] == "Domain Admins"


def test_invalid_risk_score_rejected():
    with pytest.raises(ValueError):
        PrivilegeActivityConfig(risk_score=101)
