
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from .database import SessionLocal
from .models import Alert
from .schemas import AlertResponse, AlertListResponse


router = APIRouter(
    prefix="/api/alerts",
    tags=["Alerts"]
)


# Database session dependency.
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# Retrieve alerts with pagination.
@router.get("", response_model=AlertListResponse)
def get_alerts(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    alerts = (
        db.query(Alert)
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
