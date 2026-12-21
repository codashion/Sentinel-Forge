# SentinelForge — Alert API and Phase 3 Integration Test Report

**Report date:** 21 December 2026  
**Project:** SentinelForge — AI-Assisted SOC & Threat Detection Platform  
**Backend:** FastAPI, SQLAlchemy, PostgreSQL 16  
**Automated testing:** Pytest  
**Test database:** In-memory SQLite for automated tests; PostgreSQL for live integration checks

## 1. Executive summary

The complete repository-wide automated test suite completed successfully: **121 passed, 0 failed, 1 non-blocking warning** in 2.30 seconds.

The live detection-to-alert integration was also exercised against the running backend. The endpoint analysed 13 security events and produced 9 detection results. Those results persisted 13 alert records, with zero detection errors and zero persistence errors. Running detection a second time left the alert collection at 13 records, confirming sequential duplicate prevention for the tested data.

## 2. Automated test results

| Measure | Result |
|---|---:|
| Tests collected | 121 |
| Passed | 121 |
| Failed | 0 |
| Warnings | 1 |
| Runtime | 2.30 seconds |

The test run included:

- Detection rule tests: brute-force, suspicious-IP and privilege-activity.
- Detection contracts and engine behaviour.
- Linux and Windows log parser tests.
- Database connection test.
- Alert API tests: retrieval, filters, pagination, validation and status transitions.
- Alert service tests: creation, duplicate prevention, rollback, multi-event persistence and empty event IDs.
- CSV ingestion tests.
- Security event ingestion tests, including bulk ingestion.

## 3. Live integration verification

The running API was checked through PowerShell.

| Check | Observed result |
|---|---|
| Health endpoint | `healthy` |
| Events analysed | 13 |
| Detection results | 9 |
| Detection errors | 0 |
| Persisted alert records reported | 13 |
| Persistence errors | 0 |
| Alert collection count after first run | 13 |
| Alert collection count after second run | 13 |

### Detection breakdown

- One brute-force detection (`BRUTE_FORCE_001`) correlated five failed-login events.
- Five suspicious-IP detections (`SUSPICIOUS_IP_001`) matched the five events from the configured test IP.
- Three privilege-activity detections (`PRIVILEGE_ACTIVITY_001`) covered privilege assignment, account creation and group-membership change events.

### Alert record design

The current database uniqueness identity is `(event_id, rule_id)`. Therefore, the correlated brute-force result produces one alert per supporting event for that rule. Each of those alert records retains the complete correlated event ID list in its evidence. This is why 9 detection results corresponded to 13 alert records in the live test. It is expected behaviour under the current schema.

The detection endpoint's `alerts_processed` value counts alerts returned by persistence, including existing alerts returned by duplicate prevention. It should not be interpreted as a count of newly inserted rows.

## 4. API coverage

The alert API test suite exercises:

- `GET /api/alerts` — collection retrieval, filtering and pagination.
- `GET /api/alerts/{alert_id}` — individual alert retrieval.
- `PATCH /api/alerts/{alert_id}/status` — status updates and transition validation.

The integrated application also exposes the event and detection routes, including:

- `POST /api/detection/run`
- `GET /api/events`
- `POST /api/events/bulk`

OpenAPI verification previously confirmed the detection and alert route registrations.

## 5. Warning

One non-blocking `StarletteDeprecationWarning` remains. It reports that using `httpx` with `starlette.testclient` is deprecated and recommends installing `httpx2`. The warning did not cause a test failure.

## 6. Known scope limitations

- Date-range alert filtering is not currently implemented.
- Client-selectable sorting is not currently implemented; alerts are sorted by descending alert ID.
- Automated tests use in-memory SQLite. PostgreSQL behaviour was separately exercised through live API and database checks.
- Sequential duplicate prevention was verified. Concurrent duplicate handling has a database uniqueness constraint and recovery path, but a dedicated real-PostgreSQL concurrency stress test is still recommended before production use.

## 7. Conclusion

The repository-wide automated regression suite passed in full. Live integration confirmed that detection results were persisted and retrievable as alert records, with no reported detection or persistence errors. The remaining warning is a dependency deprecation notice, not a functional test failure.
