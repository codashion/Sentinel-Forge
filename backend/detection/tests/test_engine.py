from datetime import datetime, timezone

from backend.detection.contracts import DetectionResult
from backend.detection.engine import DetectionEngine


class SuccessfulRule:
    rule_id = "TEST_001"
    rule_name = "Successful Test Rule"
    enabled = True

    def evaluate(self, events):
        return [
            DetectionResult(
                rule_id=self.rule_id,
                rule_name=self.rule_name,
                title="Test detection",
                description="Test detection generated successfully.",
                severity="medium",
                risk_score=50,
                event_ids=(1,),
                first_seen=datetime.now(timezone.utc),
                last_seen=datetime.now(timezone.utc),
            )
        ]


class FailingRule:
    rule_id = "TEST_002"
    rule_name = "Failing Test Rule"
    enabled = True

    def evaluate(self, events):
        raise RuntimeError("Simulated rule failure")


class DisabledRule:
    rule_id = "TEST_003"
    rule_name = "Disabled Test Rule"
    enabled = False

    def evaluate(self, events):
        raise RuntimeError("Disabled rule should not execute")


class InvalidResultRule:
    rule_id = "TEST_004"
    rule_name = "Invalid Result Rule"
    enabled = True

    def evaluate(self, events):
        return ["not a DetectionResult"]


def test_engine_collects_successful_results():
    engine = DetectionEngine()

    run = engine.evaluate([], [SuccessfulRule()])

    assert len(run.results) == 1
    assert run.results[0].rule_id == "TEST_001"
    assert len(run.errors) == 0


def test_engine_continues_after_rule_failure():
    engine = DetectionEngine()

    run = engine.evaluate(
        [],
        [FailingRule(), SuccessfulRule()]
    )

    assert len(run.results) == 1
    assert len(run.errors) == 1
    assert run.errors[0].rule_id == "TEST_002"


def test_engine_skips_disabled_rules():
    engine = DetectionEngine()

    run = engine.evaluate([], [DisabledRule()])

    assert len(run.results) == 0
    assert len(run.errors) == 0


def test_engine_rejects_invalid_rule_results():
    engine = DetectionEngine()

    run = engine.evaluate([], [InvalidResultRule()])

    assert len(run.results) == 0
    assert len(run.errors) == 1
    assert "invalid result object" in run.errors[0].error_message