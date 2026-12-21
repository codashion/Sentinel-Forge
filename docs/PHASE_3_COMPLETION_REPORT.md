# SentinelForge — Phase 3 Completion Report

**Report date:** 21 December 2026  
**Project:** SentinelForge — AI-Assisted SOC & Threat Detection Platform  
**Phase:** Phase 3 — Security Detection Engine and Alert Management Integration  
**Repository:** https://github.com/codashion/Sentinel-Forge

## 1. Executive summary

Phase 3 delivered a rule-based security detection engine and integrated it with alert persistence and REST APIs. The system can accept normalized security events, evaluate detection rules, produce explainable detection results, persist corresponding alerts and expose those alerts for investigation and status management.

The final repository-wide automated test run reported **121 passed, 0 failed and 1 non-blocking deprecation warning** in 2.30 seconds. Live verification analysed 13 events, produced 9 detection results and persisted 13 alert records with zero detection errors and zero persistence errors. A second run left the alert count at 13, demonstrating sequential duplicate prevention for the tested event set.

## 2. Phase 3 objectives

1. Establish a reusable detection-result contract.
2. Implement an extensible engine that evaluates independent detection rules.
3. Detect suspicious authentication, IP and privilege-related activity.
4. Persist detection outcomes as investigation-ready alerts.
5. Expose alert retrieval, filtering, pagination and status-management APIs.
6. Verify integration and regression behaviour through automated and live tests.

## 3. Architecture and workflow

The Phase 3 workflow is:

1. **Event ingestion:** security events enter the backend through event and bulk-ingestion interfaces, or CSV ingestion.
2. **Parsing and normalization:** Linux and Windows log parsers map raw records into normalized event fields.
3. **Detection:** the detection engine evaluates enabled rules against normalized events.
4. **Detection result:** a structured result carries rule identity, severity, risk score, event IDs, timestamps and evidence.
5. **Alert persistence:** the alert service maps detection results into database records, validates referenced security events and stores evidence.
6. **Alert management:** REST endpoints retrieve, filter, paginate and update alert status.

## 4. Detection engine

### 4.1 Detection contracts

The engine uses a structured detection-result contract with fields including:

- Rule ID and rule name.
- Title and description.
- Severity and risk score.
- Source IP, username and host context.
- First-seen and last-seen timestamps.
- Supporting event IDs.
- Evidence and MITRE ATT&CK technique reference.

The contract validates important invariants, including risk-score bounds, valid severity, non-empty rule identity, unique event IDs and timezone-aware timestamps.

### 4.2 Implemented detection rules

| Rule | Purpose | Detection behaviour | MITRE reference |
|---|---|---|---|
| `BRUTE_FORCE_001` | Brute-force login activity | Correlates repeated failed logins by source IP and username within a configured time window; default threshold is five failures in five minutes. | T1110 |
| `SUSPICIOUS_IP_001` | Activity from configured suspicious IPs | Matches event source IPs against the configured suspicious-IP list. | Rule-specific context |
| `PRIVILEGE_ACTIVITY_001` | Privilege and account changes | Detects privilege assignment, account creation and group-membership changes. | T1136 for account creation; T1098 for account/group changes |

The suspicious IP list is configurable through `SENTINELFORGE_SUSPICIOUS_IPS`. The test environment used `203.0.113.10`.

The engine evaluates rules independently and is designed to continue processing if an individual rule fails, reporting rule errors rather than terminating the entire run.

## 5. Alert management implementation

### 5.1 Data model and migration

The alert implementation adds rule identity and evidence to the Alert model. The Alembic migration `f323b346a3c0_add_alert_rule_identity_and_evidence.py` adds the corresponding fields and a uniqueness constraint on `(event_id, rule_id)`.

The Alert record includes the event reference, rule ID, title, description, severity, risk score, status, MITRE technique, evidence and creation timestamp.

### 5.2 Persistence and deduplication

The alert service supports the existing single-event alert creation path and an engine integration path for multi-event detection results.

For each supporting event ID, the integration path creates or retrieves an alert associated with the detection rule. The complete detection evidence—including the correlated event ID list and contextual fields—is retained in each alert's evidence.

The service validates that referenced security events exist and rolls back the transaction when persistence fails. Duplicate identity is protected by the `(event_id, rule_id)` database constraint and a recovery path for integrity conflicts.

**Important design clarification:** one detection result can produce multiple alert rows. For example, one brute-force detection spanning five events creates five alert rows for the same rule, one per event. The evidence in each row preserves the full correlation. This matches the current schema and uniqueness constraint.

### 5.3 REST APIs

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/alerts` | List alerts with filtering and pagination |
| `GET` | `/api/alerts/{alert_id}` | Retrieve one alert |
| `PATCH` | `/api/alerts/{alert_id}/status` | Update alert status |
| `POST` | `/api/detection/run` | Run detection and persist generated alerts |

Alert collection filters include severity, status, rule ID, source IP and username. Pagination uses limit and offset. Status validation rejects unsupported values and invalid transitions.

## 6. Phase 3 integration evidence

The live test data contained 13 normalized events:

- Five failed-login events from the configured test IP.
- Three privilege-related events: privilege assignment, account creation and group-membership change.
- The remaining events did not produce detections under the tested rules.

Observed live result:

| Metric | Result |
|---|---:|
| Events analysed | 13 |
| Detection results | 9 |
| Detection errors | 0 |
| Alert records | 13 |
| Persistence errors | 0 |
| Alert records after a second detection run | 13 |

The second run did not increase the alert count, confirming sequential duplicate prevention for the same event/rule pairs.

## 7. Automated testing

The full repository test command was:

```powershell
python -m pytest -v
```

Result on 21 December 2026:

```text
121 passed, 1 warning in 2.30s
```

Coverage included:

- Brute-force rule thresholds, time windows, grouping and configuration.
- Detection contracts and validation.
- Detection engine success, disabled rules and isolated rule failures.
- Suspicious-IP IPv4/IPv6 matching and invalid configuration.
- Privilege-activity rule behaviour and evidence.
- Windows and Linux parsing, timestamps and privilege-related events.
- Database connection.
- Alert API retrieval, filtering, pagination, status transitions and validation.
- Alert service creation, duplicate prevention, multi-event persistence, rollback and empty event IDs.
- CSV ingestion and event ingestion, including bulk requests.

One non-blocking warning remains: Starlette deprecates using `httpx` with `starlette.testclient` and recommends `httpx2`.

## 8. Team contributions

The following allocation reflects the work recorded in the project history and branch commits. It is a functional responsibility summary, not a claim that either contributor worked exclusively on each item.

### 8.1 Rishi — detection engine, integration and coordination

- Designed and implemented the Phase 3 detection engine foundation.
- Added the detection-result contract and engine orchestration.
- Implemented brute-force detection.
- Implemented configured suspicious-IP detection.
- Implemented privilege-activity detection.
- Integrated detection routes into the FastAPI application.
- Integrated the detection engine with Sakshi's alert service and API implementation.
- Resolved the router integration conflict while retaining event, detection and alert routers.
- Extended alert persistence to support multi-event engine detection results.
- Added evidence mapping and sequential duplicate-prevention handling.
- Coordinated integration branch and pull-request workflow.
- Performed integration, migration, API, live database and full regression verification.
- Coordinated Jira task descriptions and evidence updates.

### 8.2 Sakshi — alert management implementation

Sakshi's cumulative feature branches delivered the alert-management foundation:

- Alert database model and schema changes.
- Alembic migration for alert rule identity and evidence.
- Alert generation and persistence service.
- Alert retrieval REST endpoints.
- Alert filtering and pagination.
- Alert status management and transition validation.
- Alert API automated tests.
- Alert API documentation and test-case/report documents.
- Postman collection for alert API testing.

### 8.3 Shared outcome

The integration combined the detection engine and alert-management implementation into one application workflow. The resulting application can turn normalized security events into explainable detection results and persisted alerts that can be retrieved and managed through the API.

## 9. Jira work items

The Phase 3 Jira work tracked these deliverables:

| Jira issue | Work item |
|---|---|
| I43-18 | Alert Model, Schema and Migration |
| I43-19 | Alert Generation and Persistence |
| I43-21 | Alert REST APIs |
| I43-23 | Alert Filtering and Status Management |
| I43-27 | Alert API Testing |
| I43-29 | Detection and Alert Integration |
| I43-20 | End-to-End Testing and Documentation |

I43-29 has been marked Done. I43-20 should remain open until the final report and updated test report are committed and reviewed in the repository.

## 10. Known limitations and recommended follow-up

1. **Alert correlation model:** the current schema stores one alert per event/rule pair. A future design could store one alert per detection correlation with a separate many-to-many event association if a single incident-style alert is preferred.
2. **Response metric naming:** `alerts_processed` includes existing alerts returned by duplicate prevention; it is not strictly a newly-created-alert count. Consider returning separate `alerts_created` and `alerts_existing` values.
3. **Warning cleanup:** review the Starlette test-client deprecation and plan the compatible `httpx2` migration.
4. **Filtering enhancements:** date-range filtering and client-selectable sorting are not currently implemented.
5. **Concurrency validation:** run a dedicated concurrent persistence test against PostgreSQL before production deployment.
6. **Operational hardening:** add authentication/authorization, audit review, retention policies, monitoring and deployment configuration as later project scope requires.

## 11. Conclusion

Phase 3 achieved its principal objective: integrating rule-based security detection with persistent alert management. The implementation includes three detection-rule families, a structured detection contract, PostgreSQL-backed alert persistence, evidence retention, duplicate prevention and alert REST APIs.

The complete automated test suite passed with 121 tests and live integration checks returned zero detection and persistence errors. Phase 3 is functionally integrated and regression-tested. Final documentation commit and Jira closure of I43-20 remain the administrative completion steps.
