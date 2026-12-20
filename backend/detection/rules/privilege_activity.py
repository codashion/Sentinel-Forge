
from dataclasses import dataclass
from typing import Sequence

from backend.detection.contracts import (
    DetectionResult,
    SecurityEventLike,
)


@dataclass(frozen=True)
class PrivilegeActivityConfig:
    """Configuration for privilege-related activity detection."""

    severity: str = "high"
    risk_score: int = 85

    def __post_init__(self):
        if self.severity.lower() not in {
            "info", "low", "medium", "high", "critical"
        }:
            raise ValueError("Invalid severity")

        if not 0 <= self.risk_score <= 100:
            raise ValueError("risk_score must be between 0 and 100")


class PrivilegeActivityRule:
    """
    Detect privilege assignments, account creation,
    and security group membership changes.
    """

    rule_id = "PRIVILEGE_ACTIVITY_001"
    rule_name = "Privilege-Related Activity Detection"

    EVENT_DETAILS = {
        "privilege_assignment": {
            "title": "Special privileges assigned",
            "description": (
                "A Windows account was assigned special privileges."
            ),
            "mitre_technique": None,
        },
        "account_created": {
            "title": "Account creation detected",
            "description": (
                "A new Windows account was created."
            ),
            "mitre_technique": "T1136",
        },
        "group_membership_changed": {
            "title": "Security group membership changed",
            "description": (
                "A user was added to a security-enabled group."
            ),
            "mitre_technique": "T1098",
        },
    }

    def __init__(self, config=None, enabled=True):
        self.config = config or PrivilegeActivityConfig()
        self.enabled = enabled

    def evaluate(
        self,
        events: Sequence[SecurityEventLike],
    ) -> list[DetectionResult]:

        if not self.enabled:
            return []

        results = []

        for event in events:
            details = self.EVENT_DETAILS.get(event.event_type)

            if details is None:
                continue

            if event.id is None:
                continue

            if event.timestamp is None:
                continue

            if (
                event.timestamp.tzinfo is None
                or event.timestamp.utcoffset() is None
            ):
                continue

            metadata = event.event_metadata or {}

            evidence = {
                "event_type": event.event_type,
                "event_id": metadata.get("event_id"),
                "subject_username": metadata.get("subject_username"),
                "target_username": metadata.get("target_username"),
                "privilege_list": metadata.get("privilege_list"),
                "member_name": metadata.get("member_name"),
                "group_name": metadata.get("group_name"),
                "host": event.host,
            }

            results.append(
                DetectionResult(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    title=details["title"],
                    description=details["description"],
                    severity=self.config.severity,
                    risk_score=self.config.risk_score,
                    source_ip=event.source_ip,
                    username=event.username,
                    host=event.host,
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                    event_ids=(event.id,),
                    evidence=evidence,
                    mitre_technique=details["mitre_technique"],
                )
            )

        return results
