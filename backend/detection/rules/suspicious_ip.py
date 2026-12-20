
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Sequence

from backend.detection.contracts import (
    DetectionResult,
    SecurityEventLike,
)


@dataclass(frozen=True)
class SuspiciousIPConfig:
    """Configuration for suspicious IP detection."""

    suspicious_ips: tuple[str, ...] = ()
    severity: str = "high"
    risk_score: int = 80

    def __post_init__(self):
        if not self.suspicious_ips:
            raise ValueError(
                "At least one suspicious IP address must be configured"
            )

        normalized_ips = []

        for address in self.suspicious_ips:
            try:
                normalized = str(ip_address(address.strip()))
            except (ValueError, AttributeError):
                raise ValueError(
                    f"Invalid IP address in suspicious IP list: {address}"
                )

            normalized_ips.append(normalized)

        object.__setattr__(
            self,
            "suspicious_ips",
            tuple(sorted(set(normalized_ips))),
        )

        if self.severity.lower() not in {
            "info", "low", "medium", "high", "critical"
        }:
            raise ValueError("Invalid severity")

        if not 0 <= self.risk_score <= 100:
            raise ValueError("risk_score must be between 0 and 100")


class SuspiciousIPRule:
    """Detect security events originating from configured suspicious IPs."""

    rule_id = "SUSPICIOUS_IP_001"
    rule_name = "Suspicious IP Activity Detection"

    def __init__(self, config=None, enabled=True):
        self.config = config or SuspiciousIPConfig()
        self.enabled = enabled

        self._suspicious_ips = frozenset(
            self.config.suspicious_ips
        )

    def evaluate(
        self,
        events: Sequence[SecurityEventLike],
    ) -> list[DetectionResult]:

        results = []

        if not self.enabled:
            return results

        for event in events:

            if not event.source_ip:
                continue

            try:
                source_ip = str(ip_address(event.source_ip.strip()))
            except (ValueError, AttributeError):
                continue

            if source_ip not in self._suspicious_ips:
                continue

            if event.id is None:
                continue

            timestamp = event.timestamp

            if (
                timestamp is None
                or timestamp.tzinfo is None
                or timestamp.utcoffset() is None
            ):
                continue

            results.append(
                DetectionResult(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    title="Activity from configured suspicious IP",
                    description=(
                        f"Security event '{event.event_type}' originated "
                        f"from configured suspicious IP address "
                        f"'{source_ip}'."
                    ),
                    severity=self.config.severity,
                    risk_score=self.config.risk_score,
                    source_ip=source_ip,
                    username=event.username,
                    host=event.host,
                    first_seen=timestamp,
                    last_seen=timestamp,
                    event_ids=(event.id,),
                    evidence={
                        "matched_ip": source_ip,
                        "event_type": event.event_type,
                        "configured_indicator": True,
                    },
                    mitre_technique=None,
                )
            )

        return results