
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from backend.models import Alert, SecurityEvent
from backend.schemas import DetectionResult as AlertDetectionInput
from backend.detection.contracts import (
    DetectionResult as EngineDetectionResult,
)


def _create_or_get_alert(
    db: Session,
    event_id: int,
    rule_id: str,
    title: str,
    description: str,
    severity: str,
    risk_score: int,
    mitre_technique: str | None,
    evidence: dict,
) -> Alert:
    event = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.id == event_id)
        .first()
    )

    if event is None:
        raise ValueError(
            f"Security event {event_id} does not exist."
        )

    existing = (
        db.query(Alert)
        .filter(
            Alert.event_id == event_id,
            Alert.rule_id == rule_id,
        )
        .first()
    )

    if existing is not None:
        return existing

    alert = Alert(
        event_id=event_id,
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        risk_score=risk_score,
        mitre_technique=mitre_technique,
        evidence=evidence,
        status="open",
    )

    db.add(alert)
    db.flush()

    return alert


def create_alert(
    db: Session,
    detection: AlertDetectionInput,
) -> Alert:
    """Preserve the existing single-event alert API."""

    try:
        alert = _create_or_get_alert(
            db=db,
            event_id=detection.event_id,
            rule_id=detection.rule_id,
            title=detection.title,
            description=detection.description,
            severity=detection.severity,
            risk_score=detection.risk_score,
            mitre_technique=detection.mitre_technique,
            evidence=detection.evidence,
        )

        db.commit()
        db.refresh(alert)
        return alert

    except IntegrityError:
        db.rollback()

        existing = (
            db.query(Alert)
            .filter(
                Alert.event_id == detection.event_id,
                Alert.rule_id == detection.rule_id,
            )
            .first()
        )

        if existing is not None:
            return existing

        raise

    except Exception:
        db.rollback()
        raise


def create_alerts(
    db: Session,
    detection: EngineDetectionResult,
) -> list[Alert]:
    """
    Persist an engine detection as one alert per event ID.

    The complete detection is stored in each alert's evidence.
    All alerts from one detection are committed together.
    """

    if not detection.event_ids:
        return []

    evidence = dict(detection.evidence)

    evidence.update({
        "source_ip": detection.source_ip,
        "username": detection.username,
        "host": detection.host,
        "event_ids": list(detection.event_ids),
        "first_seen": (
            detection.first_seen.isoformat()
            if detection.first_seen else None
        ),
        "last_seen": (
            detection.last_seen.isoformat()
            if detection.last_seen else None
        ),
    })

    try:
        alerts = []

        for event_id in detection.event_ids:
            alert = _create_or_get_alert(
                db=db,
                event_id=event_id,
                rule_id=detection.rule_id,
                title=detection.title,
                description=detection.description,
                severity=detection.severity.lower(),
                risk_score=detection.risk_score,
                mitre_technique=detection.mitre_technique,
                evidence=evidence,
            )

            alerts.append(alert)

        db.commit()

        for alert in alerts:
            db.refresh(alert)

        return alerts

    except IntegrityError:
        db.rollback()

        existing_alerts = (
            db.query(Alert)
            .filter(
                Alert.event_id.in_(detection.event_ids),
                Alert.rule_id == detection.rule_id,
            )
            .all()
        )

        alerts_by_event = {
            alert.event_id: alert
            for alert in existing_alerts
        }

        expected_event_ids = set(detection.event_ids)

        if expected_event_ids.issubset(alerts_by_event):
            return [
                alerts_by_event[event_id]
                for event_id in detection.event_ids
            ]

        raise

    except Exception:
        db.rollback()
        raise