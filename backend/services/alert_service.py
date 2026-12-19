
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from backend.models import Alert, SecurityEvent
from backend.schemas import DetectionResult


def create_alert(
    db: Session,
    detection: DetectionResult
) -> Alert:
    """
    Persist a detection result as an alert.

    One alert is allowed per event_id + rule_id.
    """

    try:
        # 1. Check whether the security event exists.
        event = db.query(SecurityEvent).filter(
            SecurityEvent.id == detection.event_id
        ).first()

        if event is None:
            raise ValueError(
                f"Security event {detection.event_id} does not exist."
            )

        # 2. Check for an existing alert.
        existing_alert = db.query(Alert).filter(
            Alert.event_id == detection.event_id,
            Alert.rule_id == detection.rule_id
        ).first()

        if existing_alert is not None:
            return existing_alert

        # 3. Create the alert.
        alert = Alert(
            event_id=detection.event_id,
            rule_id=detection.rule_id,
            title=detection.title,
            description=detection.description,
            severity=detection.severity,
            risk_score=detection.risk_score,
            mitre_technique=detection.mitre_technique,
            evidence=detection.evidence,
            status="open"
        )

        # 4. Persist the alert.
        db.add(alert)
        db.commit()
        db.refresh(alert)

        return alert

    except IntegrityError:
        db.rollback()

        # Handle a concurrent duplicate insertion.
        existing_alert = db.query(Alert).filter(
            Alert.event_id == detection.event_id,
            Alert.rule_id == detection.rule_id
        ).first()

        if existing_alert is not None:
            return existing_alert

        raise

    except SQLAlchemyError:
        db.rollback()
        raise

    except Exception:
        db.rollback()
        raise
