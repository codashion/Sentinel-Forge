
import pytest

from datetime import datetime, timezone

from backend.detection.contracts import DetectionResult as EngineDetectionResult
from backend.services.alert_service import create_alerts
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.database import Base
from backend.models import SecurityEvent, Alert
from backend.schemas import DetectionResult
from backend.services.alert_service import create_alert


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=engine)

    TestingSession = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )

    session = TestingSession()

    yield session

    session.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def security_event(db):
    event = SecurityEvent(
        event_type="failed_login",
        host="test-server",
        severity="medium",
        source_ip="192.168.1.10",
        raw_log="Failed SSH login attempt",
        event_metadata={"severity": "medium"},
    )

    db.add(event)
    db.commit()
    db.refresh(event)

    return event


def make_detection(event_id, rule_id="BRUTE_FORCE_001"):
    return DetectionResult(
        event_id=event_id,
        rule_id=rule_id,
        title="Possible Brute Force Attack",
        description="Multiple failed login attempts detected",
        severity="high",
        risk_score=85,
        mitre_technique="T1110",
        evidence={
            "failed_attempts": 10,
            "source_ip": "192.168.1.10",
        },
    )


def test_successful_alert_creation(db, security_event):
    detection = make_detection(security_event.id)

    alert = create_alert(db, detection)

    assert alert.id is not None
    assert alert.event_id == security_event.id
    assert alert.rule_id == "BRUTE_FORCE_001"
    assert alert.severity == "high"
    assert alert.risk_score == 85
    assert alert.status == "open"
    assert alert.evidence["failed_attempts"] == 10


def test_invalid_event_id(db):
    detection = make_detection(9999)

    with pytest.raises(
        ValueError,
        match="does not exist"
    ):
        create_alert(db, detection)

    assert db.query(Alert).count() == 0


def test_duplicate_alert_prevention(db, security_event):
    detection = make_detection(security_event.id)

    first_alert = create_alert(db, detection)
    second_alert = create_alert(db, detection)

    assert first_alert.id == second_alert.id
    assert db.query(Alert).count() == 1


def test_different_rules_create_separate_alerts(
    db,
    security_event
):
    first_detection = make_detection(
        security_event.id,
        "BRUTE_FORCE_001"
    )

    second_detection = make_detection(
        security_event.id,
        "SUSPICIOUS_LOGIN_001"
    )

    first_alert = create_alert(db, first_detection)
    second_alert = create_alert(db, second_detection)

    assert first_alert.id != second_alert.id
    assert db.query(Alert).count() == 2


def test_database_error_rolls_back(db, security_event):
    detection = make_detection(security_event.id)

    def fail_commit():
        raise RuntimeError("Simulated database failure")

    db.commit = fail_commit

    with pytest.raises(
        RuntimeError,
        match="Simulated database failure"
    ):
        create_alert(db, detection)

    db.rollback()

    assert db.query(Alert).count() == 0


def make_engine_detection(event_ids, rule_id="BRUTE_FORCE_001"):
    now = datetime.now(timezone.utc)

    return EngineDetectionResult(
        rule_id=rule_id,
        rule_name="Brute Force Detection",
        title="Possible Brute Force Attack",
        description="Multiple failed login attempts detected",
        severity="high",
        risk_score=85,
        source_ip="192.168.1.10",
        username="test_user",
        host="test-server",
        first_seen=now,
        last_seen=now,
        event_ids=tuple(event_ids),
        evidence={
            "failed_attempts": 10,
            "source_ip": "192.168.1.10",
        },
        mitre_technique="T1110",
    )

def test_create_alerts_for_multiple_events(db):
    events = []

    for _ in range(2):
        event = SecurityEvent(
            event_type="failed_login",
            host="test-server",
            severity="medium",
            source_ip="192.168.1.10",
            raw_log="Failed SSH login attempt",
            event_metadata={"severity": "medium"},
        )
        db.add(event)
        events.append(event)

    db.commit()

    for event in events:
        db.refresh(event)

    detection = make_engine_detection(
        [event.id for event in events]
    )

    alerts = create_alerts(db, detection)

    assert len(alerts) == 2
    assert db.query(Alert).count() == 2

    for alert in alerts:
        assert alert.rule_id == "BRUTE_FORCE_001"
        assert alert.severity == "high"
        assert alert.evidence["event_ids"] == [
            event.id for event in events
        ]


def test_create_alerts_prevents_duplicates(db):
    event = SecurityEvent(
        event_type="failed_login",
        host="test-server",
        severity="medium",
        source_ip="192.168.1.10",
        raw_log="Failed SSH login attempt",
        event_metadata={"severity": "medium"},
    )

    db.add(event)
    db.commit()
    db.refresh(event)

    detection = make_engine_detection([event.id])

    first_result = create_alerts(db, detection)
    second_result = create_alerts(db, detection)

    assert len(first_result) == 1
    assert len(second_result) == 1
    assert first_result[0].id == second_result[0].id
    assert db.query(Alert).count() == 1


def test_create_alerts_rolls_back_invalid_event(db):
    event = SecurityEvent(
        event_type="failed_login",
        host="test-server",
        severity="medium",
        source_ip="192.168.1.10",
        raw_log="Failed SSH login attempt",
        event_metadata={"severity": "medium"},
    )

    db.add(event)
    db.commit()
    db.refresh(event)

    detection = make_engine_detection(
        [event.id, 9999]
    )

    with pytest.raises(ValueError, match="does not exist"):
        create_alerts(db, detection)

    assert db.query(Alert).count() == 0


def test_create_alerts_with_empty_event_ids(db):
    detection = make_engine_detection([])

    alerts = create_alerts(db, detection)

    assert alerts == []
    assert db.query(Alert).count() == 0
