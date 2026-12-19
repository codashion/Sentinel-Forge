
import pytest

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
