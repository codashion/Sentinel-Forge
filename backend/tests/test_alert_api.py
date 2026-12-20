
import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient

from backend.database import Base
from backend.main import app
from backend.alerts import get_db
from backend.models import SecurityEvent, Alert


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
def client(db):
    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


@pytest.fixture
def sample_alerts(db):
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

    first_alert = Alert(
        event_id=event.id,
        rule_id="BRUTE_FORCE_001",
        title="Possible Brute Force Attack",
        description="Multiple failed login attempts",
        severity="high",
        risk_score=85,
        status="open",
        mitre_technique="T1110",
        evidence={"failed_attempts": 10},
    )

    second_alert = Alert(
        event_id=event.id,
        rule_id="SUSPICIOUS_LOGIN_001",
        title="Suspicious Login",
        description="Suspicious login activity detected",
        severity="medium",
        risk_score=60,
        status="open",
        mitre_technique="T1078",
        evidence={"source_ip": "192.168.1.10"},
    )

    db.add_all([first_alert, second_alert])
    db.commit()

    db.refresh(first_alert)
    db.refresh(second_alert)

    return first_alert, second_alert


def test_get_alerts_success(client, sample_alerts):
    response = client.get("/api/alerts")

    assert response.status_code == 200

    data = response.json()

    assert data["count"] == 2
    assert data["limit"] == 50
    assert data["offset"] == 0
    assert len(data["alerts"]) == 2


def test_alert_pagination(client, sample_alerts):
    response = client.get(
        "/api/alerts?limit=1&offset=0"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["count"] == 1
    assert data["limit"] == 1
    assert data["offset"] == 0


def test_get_single_alert(client, sample_alerts):
    first_alert, second_alert = sample_alerts

    response = client.get(
        f"/api/alerts/{first_alert.id}"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["id"] == first_alert.id
    assert data["title"] == "Possible Brute Force Attack"
    assert data["severity"] == "high"
    assert data["risk_score"] == 85


def test_alert_not_found(client):
    response = client.get("/api/alerts/9999")

    assert response.status_code == 404


@pytest.mark.parametrize(
    "url",
    [
        "/api/alerts?limit=0",
        "/api/alerts?limit=501",
        "/api/alerts?offset=-1",
        "/api/alerts/0",
        "/api/alerts/not-an-id",
    ],
)
def test_invalid_alert_parameters(client, url):
    response = client.get(url)

    assert response.status_code == 422
