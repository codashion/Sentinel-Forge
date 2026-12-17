
import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.database import Base
from backend.models import SecurityEvent
from backend.ingestion.csv_ingestion import ingest_csv_file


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


HEADER = (
    "source_type,event_type,source_ip,destination_ip,"
    "username,severity,raw_log,timestamp\n"
)

VALID_ROW = (
    "linux,failed_login,192.168.1.10,,admin,medium,"
    "Failed SSH login,2026-12-18T10:30:00Z\n"
)


def test_valid_csv(db):
    content = (HEADER + VALID_ROW).encode("utf-8")

    result = ingest_csv_file(content, db)

    assert result["accepted_rows"] == 1
    assert result["rejected_rows"] == 0

    event = db.query(SecurityEvent).first()

    assert event is not None
    assert event.event_type == "failed_login"
    assert event.source_ip == "192.168.1.10"
    assert event.username == "admin"
    assert event.event_metadata["severity"] == "medium"


def test_missing_headers(db):
    content = (
        "source_type,event_type,source_ip\n"
        "linux,failed_login,192.168.1.10\n"
    ).encode("utf-8")

    with pytest.raises(ValueError, match="Missing required headers"):
        ingest_csv_file(content, db)


def test_malformed_row(db):
    invalid_row = (
        "linux,failed_login,invalid-ip,,admin,high,"
        "Invalid IP,2026-12-18T10:30:00Z\n"
    )

    content = (HEADER + invalid_row).encode("utf-8")

    result = ingest_csv_file(content, db)

    assert result["accepted_rows"] == 0
    assert result["rejected_rows"] == 1
    assert result["row_errors"][0]["row"] == 2


def test_empty_file(db):
    with pytest.raises(ValueError, match="CSV file is empty"):
        ingest_csv_file(b"", db)


def test_mixed_validity_batch(db):
    invalid_row = (
        "linux,failed_login,invalid-ip,,admin,high,"
        "Invalid IP,2026-12-18T10:40:00Z\n"
    )

    content = (HEADER + VALID_ROW + invalid_row).encode("utf-8")

    result = ingest_csv_file(content, db)

    assert result["accepted_rows"] == 1
    assert result["rejected_rows"] == 1

    saved_events = db.query(SecurityEvent).all()

    assert len(saved_events) == 1
    assert saved_events[0].source_ip == "192.168.1.10"
