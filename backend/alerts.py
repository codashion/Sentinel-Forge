
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from .database import SessionLocal
from .models import Alert, SecurityEvent
from .schemas import (
    AlertResponse,
    AlertListResponse,
    AlertStatusUpdate,
)


router = APIRouter(
    prefix="/api/alerts",
    tags=["Alerts"]
)


# Allowed alert status transitions.
ALLOWED_TRANSITIONS = {
    "open": {"acknowledged", "closed"},
    "acknowledged": {"resolved", "closed"},
    "resolved": {"closed", "open"},
    "closed": {"open"},
}


# Database session dependency.
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Retrieve alerts with pagination and optional filters.
@router.get("", response_model=AlertListResponse)
def get_alerts(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    username: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    query = db.query(Alert)

    # Apply alert-level filters.
    if severity is not None:
        query = query.filter(Alert.severity == severity)

    if status is not None:
        query = query.filter(Alert.status == status)

    if rule_id is not None:
        query = query.filter(Alert.rule_id == rule_id)

    # Join security events only when event-level filters are used.
    if source_ip is not None or username is not None:
        query = query.join(
            SecurityEvent,
            Alert.event_id == SecurityEvent.id,
        )

        if source_ip is not None:
            query = query.filter(
                SecurityEvent.source_ip == source_ip
            )

        if username is not None:
            query = query.filter(
                SecurityEvent.username == username
            )

    alerts = (
        query
        .order_by(Alert.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return {
        "count": len(alerts),
        "limit": limit,
        "offset": offset,
        "alerts": alerts,
    }


# Retrieve a single alert by ID.
@router.get("/{alert_id}", response_model=AlertResponse)
def get_alert(
    alert_id: int,
    db: Session = Depends(get_db),
):
    if alert_id <= 0:
        raise HTTPException(
            status_code=422,
            detail="Alert ID must be a positive integer.",
        )

    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id)
        .first()
    )

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert with ID {alert_id} not found.",
        )

    return alert


# Update alert status with transition validation.
@router.patch(
    "/{alert_id}/status",
    response_model=AlertResponse,
)
def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    db: Session = Depends(get_db),
):
    if alert_id <= 0:
        raise HTTPException(
            status_code=422,
            detail="Alert ID must be a positive integer.",
        )

    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id)
        .first()
    )

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail=f"Alert with ID {alert_id} not found.",
        )

    new_status = payload.status
    current_status = alert.status

    # Allow idempotent updates.
    if new_status == current_status:
        return alert

    allowed_statuses = ALLOWED_TRANSITIONS.get(
        current_status,
        set(),
    )

    if new_status not in allowed_statuses:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Cannot change alert status from "
                f"'{current_status}' to '{new_status}'."
            ),
        )

    alert.status = new_status

    try:
        db.commit()
        db.refresh(alert)
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to update alert status.",
        )

    return alert
