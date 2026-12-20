from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from typing import Sequence

from backend.detection.contracts import (
    DetectionResult,
    SecurityEventLike,
)


@dataclass(frozen=True)
class BruteForceConfig:
    """Configuration for brute-force login detection."""

    threshold: int = 5
    window_minutes: int = 5
    severity: str = "high"
    risk_score: int = 85

    def __post_init__(self):
        if self.threshold < 2:
            raise ValueError("threshold must be at least 2")

        if self.window_minutes < 1:
            raise ValueError("window_minutes must be at least 1")

        if self.severity.lower() not in {
            "info", "low", "medium", "high", "critical"
        }:
            raise ValueError("Invalid severity")

        if not 0 <= self.risk_score <= 100:
            raise ValueError("risk_score must be between 0 and 100")


class BruteForceRule:
    """Detect repeated failed login attempts from one IP per username."""

    rule_id = "BRUTE_FORCE_001"
    rule_name = "Brute Force Login Detection"

    def __init__(self, config=None, enabled=True):
        self.config = config or BruteForceConfig()
        self.enabled = enabled

    def evaluate(
        self,
        events: Sequence[SecurityEventLike],
    ) -> list[DetectionResult]:

        grouped_events = defaultdict(list)

        for event in events:
            if event.event_type != "failed_login":
                continue

            if not event.source_ip or not event.username:
                continue

            timestamp = event.timestamp

            if timestamp is None or timestamp.tzinfo is None:
                continue

            if timestamp.utcoffset() is None:
                continue

            if event.id is None:
                continue

            key = (event.source_ip, event.username)

            grouped_events[key].append(event)

        results = []

        window = timedelta(minutes=self.config.window_minutes)

        for (source_ip, username), group in grouped_events.items():

            sorted_events = sorted(
                group,
                key=lambda event: event.timestamp,
            )

            left = 0

            for right in range(len(sorted_events)):

                while (
                    sorted_events[right].timestamp
                    - sorted_events[left].timestamp
                    > window
                ):
                    left += 1

                matching_events = sorted_events[left:right + 1]

                if len(matching_events) < self.config.threshold:
                    continue

                first_seen = matching_events[0].timestamp
                last_seen = matching_events[-1].timestamp

                results.append(
                    DetectionResult(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        title="Possible brute-force login attack",
                        description=(
                            f"{len(matching_events)} failed login attempts "
                            f"were detected for username '{username}' "
                            f"from source IP '{source_ip}' within "
                            f"{self.config.window_minutes} minutes."
                        ),
                        severity=self.config.severity,
                        risk_score=self.config.risk_score,
                        source_ip=source_ip,
                        username=username,
                        host=matching_events[-1].host,
                        first_seen=first_seen,
                        last_seen=last_seen,
                        event_ids=tuple(
                            event.id for event in matching_events
                        ),
                        evidence={
                            "failed_attempts": len(matching_events),
                            "threshold": self.config.threshold,
                            "window_minutes": self.config.window_minutes,
                            "source_ip": source_ip,
                            "username": username,
                        },
                        mitre_technique="T1110",
                    )
                )

                # One detection per source IP and username per evaluation.
                break

        return results