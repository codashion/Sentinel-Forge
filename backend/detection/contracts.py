from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Protocol, Sequence


@dataclass(frozen=True)
class DetectionResult:
    """
    Standardized output produced by a detection rule.

    Detection rules return this object when suspicious activity
    is identified. Database persistence is handled separately.
    """

    rule_id: str
    rule_name: str
    title: str
    description: str
    severity: str
    risk_score: int

    source_ip: str | None = None
    username: str | None = None
    host: str | None = None

    first_seen: datetime | None = None
    last_seen: datetime | None = None

    event_ids: tuple[int, ...] = field(default_factory=tuple)
    evidence: Mapping[str, Any] = field(default_factory=dict)

    mitre_technique: str | None = None

    def __post_init__(self) -> None:
        if not 0 <= self.risk_score <= 100:
            raise ValueError("risk_score must be between 0 and 100")

        if not self.rule_id.strip():
            raise ValueError("rule_id cannot be empty")

        if not self.rule_name.strip():
            raise ValueError("rule_name cannot be empty")

        if not self.title.strip():
            raise ValueError("title cannot be empty")

        if self.severity.lower() not in {
            "info", "low", "medium", "high", "critical"
        }:
            raise ValueError("Invalid severity value")

        if len(set(self.event_ids)) != len(self.event_ids):
            raise ValueError("event_ids cannot contain duplicates")

        for timestamp in (self.first_seen, self.last_seen):
            if timestamp is not None:
                if timestamp.tzinfo is None or timestamp.utcoffset() is None:
                    raise ValueError("Detection timestamps must be timezone-aware")

        if (
            self.first_seen is not None
            and self.last_seen is not None
            and self.first_seen > self.last_seen
        ):
            raise ValueError("first_seen cannot be later than last_seen")


class SecurityEventLike(Protocol):
    """
    Minimum event attributes required by detection rules.
    Compatible with the existing SQLAlchemy SecurityEvent model.
    """

    id: int
    event_type: str
    host: str
    severity: str
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    raw_log: str | None
    event_metadata: dict[str, Any] | None
    timestamp: datetime


class DetectionRule(Protocol):
    """
    Common interface that every detection rule must implement.
    """

    rule_id: str
    rule_name: str
    enabled: bool

    def evaluate(
        self,
        events: Sequence[SecurityEventLike],
    ) -> list[DetectionResult]:
        """
        Evaluate events and return zero or more detection results.
        """
        ...