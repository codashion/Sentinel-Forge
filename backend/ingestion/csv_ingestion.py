
import csv
import io
import ipaddress
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from backend.models import DataSource, SecurityEvent


REQUIRED_HEADERS = {
    "source_type",
    "event_type",
    "source_ip",
    "destination_ip",
    "username",
    "severity",
    "raw_log",
    "timestamp",
}

VALID_SEVERITIES = {"low", "medium", "high", "critical"}
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB


def validate_ip(value, field_name):
    value = value.strip()

    if not value:
        return None

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError(f"Invalid {field_name}: {value}")


def parse_timestamp(value):
    try:
        timestamp = datetime.fromisoformat(
            value.strip().replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            raise ValueError("Timestamp must include a timezone.")

        return timestamp.astimezone(timezone.utc)

    except ValueError as error:
        raise ValueError(f"Invalid timestamp: {error}")


def ingest_csv_file(file_content: bytes, db: Session):
    if not file_content:
        raise ValueError("CSV file is empty.")

    if len(file_content) > MAX_FILE_SIZE:
        raise ValueError("CSV file exceeds the 5 MB limit.")

    try:
        content = file_content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("CSV must use UTF-8 encoding.")

    reader = csv.DictReader(io.StringIO(content, newline=""))

    if not reader.fieldnames:
        raise ValueError("CSV headers are missing.")

    headers = [header.strip() for header in reader.fieldnames]

    if len(headers) != len(set(headers)):
        raise ValueError("Duplicate CSV headers are not allowed.")

    missing_headers = REQUIRED_HEADERS - set(headers)

    if missing_headers:
        raise ValueError(
            "Missing required headers: " +
            ", ".join(sorted(missing_headers))
        )

    accepted = 0
    rejected = 0
    row_errors = []

    for row_number, raw_row in enumerate(reader, start=2):
        try:
            if None in raw_row:
                raise ValueError("Row contains extra columns.")

            if any(value is None for value in raw_row.values()):
                raise ValueError("Row contains missing columns.")

            row = {
                key.strip(): (value or "").strip()
                for key, value in raw_row.items()
            }

            source_type = row["source_type"].lower()
            event_type = row["event_type"]
            severity = row["severity"].lower()
            raw_log = row["raw_log"]
            username = row["username"]

            if not source_type:
                raise ValueError("source_type is required.")

            if not event_type:
                raise ValueError("event_type is required.")

            if not raw_log:
                raise ValueError("raw_log is required.")

            if username and len(username) > 100:
                raise ValueError("username exceeds 100 characters.")

            if severity not in VALID_SEVERITIES:
                raise ValueError(
                    "severity must be low, medium, high, or critical."
                )

            if len(event_type) > 100:
                raise ValueError("event_type exceeds 100 characters.")

            source_ip = validate_ip(row["source_ip"], "source_ip")
            destination_ip = validate_ip(
                row["destination_ip"], "destination_ip"
            )
            timestamp = parse_timestamp(row["timestamp"])

            if len(source_type) > 50:
                raise ValueError("source_type exceeds 50 characters.")

            source = (
                db.query(DataSource)
                .filter(DataSource.source_type == source_type)
                .first()
            )

            if source is None:
                source = DataSource(
                    name=f"{source_type.title()} CSV Import",
                    source_type=source_type,
                    description="Automatically created during CSV ingestion",
                    is_active=True,
                )
                db.add(source)
                db.flush()

           
            event = SecurityEvent(
                source_id=source.id,
                event_type=event_type,
                host=source_ip or source_type,
                severity=severity,
                source_ip=source_ip,
                destination_ip=destination_ip,
                username=username or None,
                raw_log=raw_log,
                event_metadata={
                    "severity": severity,
                    "ingestion_source": "csv",
                },
                timestamp=timestamp,
            )


            db.add(event)
            db.flush()
            accepted += 1

        except (ValueError, KeyError) as error:
            rejected += 1
            row_errors.append({
                "row": row_number,
                "error": str(error),
            })

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise

    return {
        "accepted_rows": accepted,
        "rejected_rows": rejected,
        "row_errors": row_errors,
    }
