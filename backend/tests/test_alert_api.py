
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
	username="admin",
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

# Task 09: Alert filtering tests.

def test_filter_alerts_by_severity(client, sample_alerts):
    response = client.get("/api/alerts?severity=high")

    assert response.status_code == 200
    data = response.json()

    assert data["count"] == 1
    assert data["alerts"][0]["severity"] == "high"


def test_filter_alerts_by_status(client, sample_alerts):
    response = client.get("/api/alerts?status=open")

    assert response.status_code == 200
    assert response.json()["count"] == 2


def test_filter_alerts_by_rule_id(client, sample_alerts):
    response = client.get(
        "/api/alerts?rule_id=BRUTE_FORCE_001"
    )

    assert response.status_code == 200
    data = response.json()

    assert data["count"] == 1
    assert data["alerts"][0]["rule_id"] == "BRUTE_FORCE_001"


def test_filter_alerts_by_source_ip(client, sample_alerts):
    response = client.get(
        "/api/alerts?source_ip=192.168.1.10"
    )

    assert response.status_code == 200
    assert response.json()["count"] == 2


def test_filter_alerts_by_username(client, sample_alerts):
    response = client.get(
        "/api/alerts?username=admin"
    )

    assert response.status_code == 200
    assert response.json()["count"] == 2


def test_combined_alert_filters(client, sample_alerts):
    response = client.get(
        "/api/alerts?severity=high&status=open"
        "&source_ip=192.168.1.10&username=admin"
    )

    assert response.status_code == 200
    data = response.json()

    assert data["count"] == 1
    assert data["alerts"][0]["severity"] == "high"

# Task 09: Alert status management tests.

def test_update_alert_status_success(client, sample_alerts):
    first_alert, _ = sample_alerts

    response = client.patch(
        f"/api/alerts/{first_alert.id}/status",
        json={"status": "acknowledged"},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "acknowledged"
    assert data["title"] == "Possible Brute Force Attack"
    assert data["severity"] == "high"
    assert data["risk_score"] == 85


def test_alert_status_transition_sequence(client, sample_alerts):
    first_alert, _ = sample_alerts
    url = f"/api/alerts/{first_alert.id}/status"

    for status in ["acknowledged", "resolved", "closed", "open"]:
        response = client.patch(
            url,
            json={"status": status},
        )

        assert response.status_code == 200
        assert response.json()["status"] == status


def test_invalid_alert_status(client, sample_alerts):
    first_alert, _ = sample_alerts

    response = client.patch(
        f"/api/alerts/{first_alert.id}/status",
        json={"status": "pending"},
    )

    assert response.status_code == 422


def test_invalid_alert_status_transition(client, sample_alerts):
    first_alert, _ = sample_alerts

    # Direct transition from open to resolved is not allowed.
    response = client.patch(
        f"/api/alerts/{first_alert.id}/status",
        json={"status": "resolved"},
    )

    assert response.status_code == 409


def test_update_missing_alert_status(client):
    response = client.patch(
        "/api/alerts/9999/status",
        json={"status": "acknowledged"},
    )

    assert response.status_code == 404


def test_repeat_same_alert_status(client, sample_alerts):
    first_alert, _ = sample_alerts

    response = client.patch(
        f"/api/alerts/{first_alert.id}/status",
        json={"status": "open"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "open"


def test_status_update_rejects_extra_fields(client, sample_alerts):
    first_alert, _ = sample_alerts

    response = client.patch(
        f"/api/alerts/{first_alert.id}/status",
        json={
            "status": "acknowledged",
            "severity": "critical",
        },
    )

    assert response.status_code == 422


# Task 10: Comprehensive API response validation tests.

def test_alert_collection_response_structure(client, sample_alerts):
    response = client.get("/api/alerts")

    assert response.status_code == 200
    data = response.json()

    assert set(data.keys()) == {
        "count", "limit", "offset", "alerts"
    }

    assert isinstance(data["count"], int)
    assert isinstance(data["limit"], int)
    assert isinstance(data["offset"], int)
    assert isinstance(data["alerts"], list)

    for alert in data["alerts"]:
        assert set(alert.keys()) == {
            "id", "event_id", "rule_id", "title",
            "description", "severity", "risk_score",
            "status", "mitre_technique", "evidence",
            "created_at",
        }


def test_single_alert_response_field_types(client, sample_alerts):
    first_alert, _ = sample_alerts

    response = client.get(f"/api/alerts/{first_alert.id}")

    assert response.status_code == 200
    data = response.json()

    assert isinstance(data["id"], int)
    assert isinstance(data["event_id"], int)
    assert isinstance(data["rule_id"], str)
    assert isinstance(data["title"], str)
    assert isinstance(data["description"], str)
    assert isinstance(data["severity"], str)
    assert isinstance(data["risk_score"], int)
    assert isinstance(data["status"], str)
    assert isinstance(data["evidence"], dict)
    assert isinstance(data["created_at"], str)

    from datetime import datetime
    datetime.fromisoformat(data["created_at"])


def test_alert_filter_with_no_matching_records(client, sample_alerts):
    response = client.get(
        "/api/alerts?severity=critical"
    )

    assert response.status_code == 200
    assert response.json()["count"] == 0
    assert response.json()["alerts"] == []


def test_alert_pagination_boundary(client, sample_alerts):
    response = client.get("/api/alerts?limit=500&offset=0")

    assert response.status_code == 200
    assert response.json()["limit"] == 500
    assert response.json()["count"] == 2


def test_alert_pagination_beyond_available_records(client, sample_alerts):
    response = client.get("/api/alerts?limit=10&offset=100")

    assert response.status_code == 200
    assert response.json()["count"] == 0
    assert response.json()["alerts"] == []


def test_alerts_are_sorted_by_descending_id(client, sample_alerts):
    response = client.get("/api/alerts")

    assert response.status_code == 200

    ids = [alert["id"] for alert in response.json()["alerts"]]

    assert ids == sorted(ids, reverse=True)


def test_combined_filters_with_no_match(client, sample_alerts):
    response = client.get(
        "/api/alerts?severity=high&status=resolved"
    )

    assert response.status_code == 200
    assert response.json()["count"] == 0


# Task 10: Negative request and error-handling tests.

def test_status_update_missing_request_body(client, sample_alerts):
    first_alert, _ = sample_alerts

    response = client.patch(
        f"/api/alerts/{first_alert.id}/status"
    )

    assert response.status_code == 422


def test_status_update_malformed_body(client, sample_alerts):
    first_alert, _ = sample_alerts

    response = client.patch(
        f"/api/alerts/{first_alert.id}/status",
        content="{invalid-json",
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 422


def test_status_update_invalid_alert_id(client, sample_alerts):
    response = client.patch(
        "/api/alerts/0/status",
        json={"status": "acknowledged"},
    )

    assert response.status_code == 422


def test_unsupported_alert_collection_method(client, sample_alerts):
    response = client.post("/api/alerts")

    assert response.status_code == 405


def test_failed_status_update_does_not_modify_alert(
    client, db, sample_alerts
):
    first_alert, _ = sample_alerts
    original_status = first_alert.status
    original_title = first_alert.title
    original_severity = first_alert.severity

    response = client.patch(
        f"/api/alerts/{first_alert.id}/status",
        json={"status": "resolved"},
    )

    assert response.status_code == 409

    db.refresh(first_alert)

    assert first_alert.status == original_status
    assert first_alert.title == original_title
    assert first_alert.severity == original_severity


def test_successful_status_update_persists_in_database(
    client, db, sample_alerts
):
    first_alert, _ = sample_alerts

    response = client.patch(
        f"/api/alerts/{first_alert.id}/status",
        json={"status": "acknowledged"},
    )

    assert response.status_code == 200

    db.refresh(first_alert)
    assert first_alert.status == "acknowledged"

    follow_up = client.get(
        f"/api/alerts/{first_alert.id}"
    )

    assert follow_up.status_code == 200
    assert follow_up.json()["status"] == "acknowledged"
