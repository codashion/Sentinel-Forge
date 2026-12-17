
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.main import app
from backend.database import Base
from backend.events import get_db
from backend.models import DataSource, SecurityEvent


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def test_app():
    # Create an isolated in-memory SQLite database.
    # Tests will not modify the development PostgreSQL database.
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )

    # Create all application tables in SQLite.
    Base.metadata.create_all(bind=engine)

    # Add test data sources.
    db = TestingSessionLocal()

    try:
        db.add_all([
            DataSource(
                name="test-windows",
                source_type="windows_event",
                description="Automated test source",
                is_active=True,
            ),
            DataSource(
                name="inactive-windows",
                source_type="windows_event",
                description="Inactive test source",
                is_active=False,
            ),
        ])

        db.commit()
    finally:
        db.close()

    # Override the API database dependency.
    def override_get_db():
        session = TestingSessionLocal()

        try:
            yield session
        finally:
            session.close()

    # Make the test session factory available to test functions.
    app.state.TestingSessionLocal = TestingSessionLocal

    app.dependency_overrides[get_db] = override_get_db

    yield app

    # Clean up after each test.
    app.dependency_overrides.pop(get_db, None)

    if hasattr(app.state, "TestingSessionLocal"):
        del app.state.TestingSessionLocal

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
async def client(test_app):
    transport = ASGITransport(app=test_app)

    async with AsyncClient(
        transport=transport,
        base_url="http://test",
    ) as test_client:
        yield test_client


def valid_event():
    return {
        "timestamp": "2026-12-18T10:30:00Z",
        "source": "test-windows",
        "host": "TEST-WIN-01",
        "event_type": "failed_login",
        "severity": "medium",
        "source_ip": "192.168.1.100",
        "destination_ip": "192.168.1.10",
        "username": "test_user",
        "raw_log": "Synthetic failed login test",
        "metadata": {
            "event_id": 4625,
            "test": True,
        },
    }


# --------------------------------------------------
# TEST 1: Successful event creation
# --------------------------------------------------

@pytest.mark.anyio
async def test_create_event_success(client):
    response = await client.post(
        "/api/events",
        json=valid_event(),
    )

    assert response.status_code == 201

    data = response.json()

    assert data["message"] == "Security event created successfully"
    assert data["event"]["id"] == 1
    assert data["event"]["host"] == "TEST-WIN-01"
    assert data["event"]["severity"] == "medium"
    assert data["event"]["metadata"]["event_id"] == 4625


# --------------------------------------------------
# TEST 2: Invalid severity
# --------------------------------------------------

@pytest.mark.anyio
async def test_invalid_severity(client):
    payload = valid_event()
    payload["severity"] = "urgent"

    response = await client.post(
        "/api/events",
        json=payload,
    )

    assert response.status_code == 422
    assert "severity must be" in response.json()["detail"]


# --------------------------------------------------
# TEST 3: Invalid source IP
# --------------------------------------------------

@pytest.mark.anyio
async def test_invalid_source_ip(client):
    payload = valid_event()
    payload["source_ip"] = "999.999.999.999"

    response = await client.post(
        "/api/events",
        json=payload,
    )

    assert response.status_code == 422
    assert "source_ip" in response.json()["detail"]


# --------------------------------------------------
# TEST 4: Invalid destination IP
# --------------------------------------------------

@pytest.mark.anyio
async def test_invalid_destination_ip(client):
    payload = valid_event()
    payload["destination_ip"] = "not-an-ip"

    response = await client.post(
        "/api/events",
        json=payload,
    )

    assert response.status_code == 422
    assert "destination_ip" in response.json()["detail"]


# --------------------------------------------------
# TEST 5: Timestamp without timezone
# --------------------------------------------------

@pytest.mark.anyio
async def test_timestamp_without_timezone(client):
    payload = valid_event()
    payload["timestamp"] = "2026-12-18T10:30:00"

    response = await client.post(
        "/api/events",
        json=payload,
    )

    assert response.status_code == 422
    assert "timezone" in response.json()["detail"]


# --------------------------------------------------
# TEST 6: Unknown data source
# --------------------------------------------------

@pytest.mark.anyio
async def test_unknown_source(client):
    payload = valid_event()
    payload["source"] = "unknown-source"

    response = await client.post(
        "/api/events",
        json=payload,
    )

    assert response.status_code == 404


# --------------------------------------------------
# TEST 7: Inactive data source
# --------------------------------------------------

@pytest.mark.anyio
async def test_inactive_source(client):
    payload = valid_event()
    payload["source"] = "inactive-windows"

    response = await client.post(
        "/api/events",
        json=payload,
    )

    assert response.status_code == 404


# --------------------------------------------------
# TEST 8: Duplicate active data source
# --------------------------------------------------

@pytest.mark.anyio
async def test_duplicate_active_source(client, test_app):
    # Use the same isolated SQLite database as the API.
    TestingSessionLocal = test_app.state.TestingSessionLocal

    db = TestingSessionLocal()

    try:
        db.add(
            DataSource(
                name="test-windows",
                source_type="windows_event",
                description="Duplicate test source",
                is_active=True,
            )
        )

        db.commit()

    finally:
        db.close()

    response = await client.post(
        "/api/events",
        json=valid_event(),
    )

    assert response.status_code == 409

    assert (
        "Multiple active data sources"
        in response.json()["detail"]
    )


# --------------------------------------------------
# TEST 9: All-valid bulk request
# --------------------------------------------------

@pytest.mark.anyio
async def test_bulk_all_valid(client):
    events = [
        valid_event(),
        valid_event(),
        valid_event(),
    ]

    events[0]["host"] = "BULK-WIN-01"
    events[1]["host"] = "BULK-WIN-02"
    events[2]["host"] = "BULK-WIN-03"

    response = await client.post(
        "/api/events/bulk",
        json=events,
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total_events"] == 3
    assert data["successful"] == 3
    assert data["failed"] == 0

    assert all(
        result["status"] == "success"
        for result in data["results"]
    )


# --------------------------------------------------
# TEST 10: Bulk ingestion preserves raw_log whitespace
# --------------------------------------------------

@pytest.mark.anyio
async def test_bulk_preserves_raw_log_whitespace(client, test_app):
    expected_raw_log = "  Synthetic failed login test  \n"

    payload = valid_event()
    payload["host"] = "BULK-RAWLOG-01"
    payload["raw_log"] = expected_raw_log

    response = await client.post(
        "/api/events/bulk",
        json=[payload],
    )

    assert response.status_code == 200

    data = response.json()

    assert data["successful"] == 1
    assert data["failed"] == 0

    # Verify the original raw log was stored in the database.
    TestingSessionLocal = test_app.state.TestingSessionLocal
    db = TestingSessionLocal()

    try:
        saved_event = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.host == "BULK-RAWLOG-01")
            .first()
        )

        assert saved_event is not None
        assert saved_event.raw_log == expected_raw_log

    finally:
        db.close()


# --------------------------------------------------
# TEST 11: Mixed valid and invalid bulk request
# --------------------------------------------------

@pytest.mark.anyio
async def test_bulk_partial_success(client):
    valid_one = valid_event()
    valid_one["host"] = "BULK-VALID-01"

    invalid_one = valid_event()
    invalid_one["host"] = "BULK-INVALID-01"
    invalid_one["severity"] = "urgent"

    valid_two = valid_event()
    valid_two["host"] = "BULK-VALID-02"

    response = await client.post(
        "/api/events/bulk",
        json=[valid_one, invalid_one, valid_two],
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total_events"] == 3
    assert data["successful"] == 2
    assert data["failed"] == 1

    assert data["results"][0]["status"] == "success"
    assert data["results"][1]["status"] == "failed"
    assert data["results"][1]["status_code"] == 422
    assert data["results"][2]["status"] == "success"


# --------------------------------------------------
# TEST 12: All-invalid bulk request
# --------------------------------------------------

@pytest.mark.anyio
async def test_bulk_all_invalid(client):
    event_one = valid_event()
    event_one["severity"] = "urgent"

    event_two = valid_event()
    event_two["source_ip"] = "invalid-ip"

    response = await client.post(
        "/api/events/bulk",
        json=[event_one, event_two],
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total_events"] == 2
    assert data["successful"] == 0
    assert data["failed"] == 2

    assert all(
        result["status"] == "failed"
        for result in data["results"]
    )


# --------------------------------------------------
# TEST 13: Empty bulk request
# --------------------------------------------------

@pytest.mark.anyio
async def test_bulk_empty_request(client):
    response = await client.post(
        "/api/events/bulk",
        json=[],
    )

    assert response.status_code == 422


# --------------------------------------------------
# TEST 14: Bulk request exceeding 500 events
# --------------------------------------------------

@pytest.mark.anyio
async def test_bulk_exceeds_maximum_limit(client):
    events = [
        valid_event()
        for _ in range(501)
    ]

    response = await client.post(
        "/api/events/bulk",
        json=events,
    )

    assert response.status_code == 422
