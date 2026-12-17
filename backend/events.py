

import ipaddress
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from .database import SessionLocal
from .models import DataSource, SecurityEvent
from .schemas import SecurityEventCreate



router = APIRouter(prefix="/api/events", tags=["Events"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def parse_timestamp(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail="timestamp must be a valid ISO-8601 datetime"
        )

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise HTTPException(
            status_code=422,
            detail="timestamp must include timezone Z or an explicit UTC offset"
        )

    return parsed.astimezone(timezone.utc)


def validate_ip(value: str | None, field_name: str):
    if value is None:
        return None

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail=f"{field_name} must be a valid IPv4 or IPv6 address"
        )


@router.post("", status_code=201)
def create_event(
    payload: SecurityEventCreate,
    db: Session = Depends(get_db)
):
    # Normalize and validate required text fields.
    source_name = payload.source.strip()
    host = payload.host.strip()
    event_type = payload.event_type.strip()
    raw_log = payload.raw_log

    if not raw_log.strip():
        raise HTTPException(
            status_code=422,
            detail="raw_log cannot be blank"
        )
    severity = payload.severity.strip().lower()

    if not source_name or not host or not event_type or not raw_log:
        raise HTTPException(
            status_code=422,
            detail="source, host, event_type and raw_log cannot be blank"
        )

    allowed_severities = {"low", "medium", "high", "critical"}
    if severity not in allowed_severities:
        raise HTTPException(
            status_code=422,
            detail="severity must be low, medium, high or critical"
        )

    event_timestamp = parse_timestamp(payload.timestamp)

    source_ip = validate_ip(payload.source_ip, "source_ip")
    destination_ip = validate_ip(
        payload.destination_ip,
        "destination_ip"
    )

    try:
        sources = (
            db.query(DataSource)
            .filter(
                DataSource.name == source_name,
                DataSource.is_active.is_(True)
            )
            .all()
        )

        if not sources:
            raise HTTPException(
                status_code=404,
                detail="No active data source found with this name"
            )

        if len(sources) > 1:
            raise HTTPException(
                status_code=409,
                detail="Multiple active data sources have this name; source must be unambiguous"
            )

        event = SecurityEvent(
            source_id=sources[0].id,
            timestamp=event_timestamp,
            host=host,
            event_type=event_type,
            severity=severity,
            source_ip=source_ip,
            destination_ip=destination_ip,
            username=payload.username,
            raw_log=raw_log,
            event_metadata=payload.event_metadata
        )

        db.add(event)
        db.commit()
        db.refresh(event)

        return {
            "message": "Security event created successfully",
            "event": {
                "id": event.id,
                "source_id": event.source_id,
                "timestamp": event.timestamp.isoformat(),
                "host": event.host,
                "event_type": event.event_type,
                "severity": event.severity,
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
                "username": event.username,
                "raw_log": event.raw_log,
                "metadata": event.event_metadata
            }
        }

    except HTTPException:
        db.rollback()
        raise

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to save security event"
        )


@router.post("/bulk", status_code=200)
def create_bulk_events(
    payloads: list[Any] = Body(
        ...,
        min_length=1,
        max_length=500,
        description="List of security events. Maximum 500 events per request."
    ),
    db: Session = Depends(get_db)
):
    results = []
    successful_count = 0
    failed_count = 0

    for index, item in enumerate(payloads):
        try:
            # Validate each event independently.
            payload = SecurityEventCreate.model_validate(item)

            source_name = payload.source.strip()
            host = payload.host.strip()
            event_type = payload.event_type.strip()
            raw_log = payload.raw_log
            severity = payload.severity.strip().lower()

            if not source_name or not host or not event_type or not raw_log.strip():
                raise HTTPException(
                    status_code=422,
                    detail="source, host, event_type and raw_log cannot be blank"
                )

            allowed_severities = {
                "low", "medium", "high", "critical"
            }

            if severity not in allowed_severities:
                raise HTTPException(
                    status_code=422,
                    detail="severity must be low, medium, high or critical"
                )

            event_timestamp = parse_timestamp(payload.timestamp)

            source_ip = validate_ip(
                payload.source_ip,
                "source_ip"
            )

            destination_ip = validate_ip(
                payload.destination_ip,
                "destination_ip"
            )

            # Resolve an existing active data source.
            sources = (
                db.query(DataSource)
                .filter(
                    DataSource.name == source_name,
                    DataSource.is_active.is_(True)
                )
                .all()
            )

            if not sources:
                raise HTTPException(
                    status_code=404,
                    detail="No active data source found with this name"
                )

            if len(sources) > 1:
                raise HTTPException(
                    status_code=409,
                    detail="Multiple active data sources have this name"
                )

            # Create the security event.
            event = SecurityEvent(
                source_id=sources[0].id,
                timestamp=event_timestamp,
                host=host,
                event_type=event_type,
                severity=severity,
                source_ip=source_ip,
                destination_ip=destination_ip,
                username=payload.username,
                raw_log=raw_log,
                event_metadata=payload.event_metadata
            )

            db.add(event)

            # Commit each event independently.
            db.commit()
            db.refresh(event)

            successful_count += 1

            results.append({
                "index": index,
                "status": "success",
                "event_id": event.id,
                "message": "Event created successfully"
            })

        except ValidationError as error:
            db.rollback()
            failed_count += 1

            results.append({
                "index": index,
                "status": "failed",
                "status_code": 422,
                "error": str(error)
            })

        except HTTPException as error:
            db.rollback()
            failed_count += 1

            results.append({
                "index": index,
                "status": "failed",
                "status_code": error.status_code,
                "error": error.detail
            })

        except Exception:
            db.rollback()
            failed_count += 1

            results.append({
                "index": index,
                "status": "failed",
                "status_code": 500,
                "error": "Failed to save security event"
            })

    return {
        "message": "Bulk event ingestion completed",
        "total_events": len(payloads),
        "successful": successful_count,
        "failed": failed_count,
        "results": results
    }
