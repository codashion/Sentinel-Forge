import os
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from backend.database import SessionLocal
from backend.models import SecurityEvent
from backend.services.alert_service import create_alerts

from backend.detection.engine import DetectionEngine
from backend.detection.rules.brute_force import BruteForceRule
from backend.detection.rules.suspicious_ip import (
    SuspiciousIPConfig,
    SuspiciousIPRule,
)
from backend.detection.rules.privilege_activity import (
    PrivilegeActivityRule,
)

router = APIRouter(
    prefix="/api/detection",
    tags=["Detection"],
)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_detection_rules():
    """Build enabled detection rules from application configuration."""

    rules = [
        BruteForceRule(),
        PrivilegeActivityRule(),
    ]

    configured_ips = os.getenv(
        "SENTINELFORGE_SUSPICIOUS_IPS", ""
    )

    suspicious_ips = tuple(
        ip.strip()
        for ip in configured_ips.split(",")
        if ip.strip()
    )

    if suspicious_ips:
        config = SuspiciousIPConfig(
            suspicious_ips=suspicious_ips
        )
        rules.append(SuspiciousIPRule(config=config))

    return rules
@router.post("/run")
def run_detection(
    limit: int = Query(default=500, ge=1, le=500),
    db: Session = Depends(get_db),
):
    """Run detection rules and persist resulting alerts."""

    events = (
        db.query(SecurityEvent)
        .order_by(
            SecurityEvent.timestamp.desc(),
            SecurityEvent.id.desc(),
        )
        .limit(limit)
        .all()
    )

    # Detection rules receive events in chronological order.
    events.reverse()

    engine = DetectionEngine()
    run = engine.evaluate(
        events=events,
        rules=get_detection_rules(),
    )

    alerts_processed = 0
    persistence_errors = []

    # Persist each detection as one alert per associated event.
    for result in run.results:
        try:
            alerts = create_alerts(db, result)
            alerts_processed += len(alerts)

        except Exception:
            persistence_errors.append({
                "rule_id": result.rule_id,
                "message": "Alert persistence failed.",
            })

    return {
        "message": "Detection execution completed.",
        "events_analyzed": len(events),
        "detections_count": len(run.results),
        "errors_count": len(run.errors),
        "detections": [
            {
                "rule_id": result.rule_id,
                "rule_name": result.rule_name,
                "title": result.title,
                "description": result.description,
                "severity": result.severity,
                "risk_score": result.risk_score,
                "source_ip": result.source_ip,
                "username": result.username,
                "host": result.host,
                "first_seen": (
                    result.first_seen.isoformat()
                    if result.first_seen else None
                ),
                "last_seen": (
                    result.last_seen.isoformat()
                    if result.last_seen else None
                ),
                "event_ids": list(result.event_ids),
                "evidence": dict(result.evidence),
                "mitre_technique": result.mitre_technique,
            }
            for result in run.results
        ],
        "alerts_processed": alerts_processed,
        "persistence_errors_count": len(persistence_errors),
        "persistence_errors": persistence_errors,
        "errors": [
            {
                "rule_id": error.rule_id,
                "rule_name": error.rule_name,
                "message": "Rule execution failed.",
            }
            for error in run.errors
        ],
        "executed_at": datetime.now(timezone.utc).isoformat(),
    }
