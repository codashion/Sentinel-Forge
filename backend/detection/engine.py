from dataclasses import dataclass, field
from typing import Sequence

from .contracts import (
    DetectionResult,
    DetectionRule,
    SecurityEventLike,
)


@dataclass(frozen=True)
class RuleExecutionError:
    """Information about a detection rule that failed during execution."""

    rule_id: str
    rule_name: str
    error_message: str


@dataclass
class DetectionRun:
    """Combined output from one detection engine execution."""

    results: list[DetectionResult] = field(default_factory=list)
    errors: list[RuleExecutionError] = field(default_factory=list)


class DetectionEngine:
    """
    Coordinates execution of independent detection rules.

    This class does not access the database or create alerts.
    """

    def evaluate(
        self,
        events: Sequence[SecurityEventLike],
        rules: Sequence[DetectionRule],
    ) -> DetectionRun:

        run = DetectionRun()

        for rule in rules:
            if not rule.enabled:
                continue

            try:
                rule_results = rule.evaluate(events)

                if not isinstance(rule_results, list):
                    raise TypeError(
                        "Detection rule must return a list of DetectionResult objects"
                    )

                for result in rule_results:
                    if not isinstance(result, DetectionResult):
                        raise TypeError(
                            "Detection rule returned an invalid result object"
                        )

                run.results.extend(rule_results)

            except Exception as exc:
                run.errors.append(
                    RuleExecutionError(
                        rule_id=getattr(rule, "rule_id", "unknown"),
                        rule_name=getattr(rule, "rule_name", "unknown"),
                        error_message=str(exc),
                    )
                )

        return run