# SentinelForge — Detection Engine Architecture

## 1. Objective

The detection engine evaluates normalized security events stored in PostgreSQL and identifies suspicious activity using configurable, rule-based detection.

The initial Phase 3 implementation will focus on:

- Brute-force login detection
- Suspicious IP activity
- Privilege-related activity

The engine will generate explainable detection results. It will not automatically block IP addresses, disable accounts, or perform containment actions.

## 2. Existing Data Models

The project already contains these SQLAlchemy models:

### SecurityEvent
- id
- source_id
- event_type
- host
- severity
- source_ip
- destination_ip
- username
- raw_log
- event_metadata
- timestamp

### Alert
- id
- event_id
- title
- description
- severity
- risk_score
- status
- mitre_technique
- created_at

The existing Alert model and alerts table must be reused. Any required schema changes should be handled through migrations.

## 3. Proposed Directory Structure

```text
backend/
    detection/
        __init__.py
        contracts.py
        engine.py
        rules/
            __init__.py
            brute_force.py
            suspicious_ip.py
            privilege_activity.py
```

### Module Responsibilities

- contracts.py: Defines the common detection rule and result interfaces.
- engine.py: Coordinates rule execution and collects detection results.
- rules/: Contains individual detection implementations.
- Alert service: Will separately handle alert creation and persistence.

Detection rules should not directly write to the database.

## 4. Detection Result Contract

Every rule should return a consistent DetectionResult containing:

- rule_id
- rule_name
- title
- description
- severity
- risk_score
- source_ip
- username
- host
- first_seen
- last_seen
- event_ids
- evidence
- mitre_technique

Risk scores must be integers between 0 and 100.

The event_ids field must preserve all supporting event IDs for detections involving multiple events.

## 5. Detection Engine Workflow

1. Retrieve a bounded collection of normalized SecurityEvent records.
2. Select enabled detection rules.
3. Validate rule configuration.
4. Execute each rule independently.
5. Collect matching DetectionResult objects.
6. Record rule execution errors without stopping unrelated rules.
7. Pass valid results to the alert-generation service.

## 6. Initial Brute-Force Detection Criteria

Initial configurable example:

- Five failed login events.
- Within a five-minute time window.
- Grouped by source IP and username.

The exact event-type values must be confirmed against the existing Windows and Linux parser output before implementing the rule.

## 7. Configuration Principles

- Rules must have configurable thresholds.
- Rules must support enabled and disabled states.
- Time windows must be explicit.
- Timestamps must use UTC.
- Invalid configuration must return a clear validation error.
- Event processing must use bounded queries.

## 8. Error Handling

- One rule failing must not stop other rules.
- Errors must identify the affected rule.
- Sensitive information must not be unnecessarily included in logs.
- Invalid events must not silently become detections.

## 9. Acceptance Criteria

- A common detection rule contract is defined.
- A consistent detection result structure is defined.
- The engine is independent of HTTP routes and database writes.
- Existing SecurityEvent and Alert models are reused.
- Multi-event evidence is supported.
- UTC and bounded event-query requirements are documented.
- The architecture supports all three planned detection rules.