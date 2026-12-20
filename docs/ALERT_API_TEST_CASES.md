\# SentinelForge – Alert API Test Case Matrix



\## 1. Test Environment



\- Application: SentinelForge FastAPI

\- API URL: http://127.0.0.1:8001

\- Database: PostgreSQL 16

\- Automated test framework: Pytest

\- API test client: FastAPI TestClient

\- Automated test database: SQLite in-memory

\- Live API database: PostgreSQL



\## 2. Test Cases



| Test ID | Test Scenario | Expected Result | Actual Result | Status |

|---|---|---|---|---|

| TC-01 | Retrieve all alerts | 200 OK | 200 OK | PASS |

| TC-02 | Retrieve alert by ID | 200 OK | 200 OK | PASS |

| TC-03 | Retrieve unknown alert | 404 Not Found | 404 | PASS |

| TC-04 | Alert ID zero | 422 | 422 | PASS |

| TC-05 | Default pagination | 200 OK | 200 OK | PASS |

| TC-06 | Custom pagination | 200 OK | 200 OK | PASS |

| TC-07 | Invalid pagination | 422 | 422 | PASS |

| TC-08 | Severity filter | Matching alerts | Verified | PASS |

| TC-09 | Status filter | Matching alerts | Verified | PASS |

| TC-10 | Rule ID filter | Matching alerts | Verified | PASS |

| TC-11 | Source IP filter | Matching alerts | Verified | PASS |

| TC-12 | Username filter | Matching alerts | Automated test | PASS |

| TC-13 | Combined filters | Matching alerts | Verified | PASS |

| TC-14 | Valid status update | 200 OK | 200 OK | PASS |

| TC-15 | Invalid status value | 422 | 422 | PASS |

| TC-16 | Invalid status transition | 409 | 409 | PASS |

| TC-17 | PATCH unknown alert | 404 | 404 | PASS |

| TC-18 | Repeat same status | Idempotent success | Verified | PASS |

| TC-19 | Database persistence | Updated record saved | Verified in PostgreSQL | PASS |

| TC-20 | Failed transition integrity | No database change | Verified in PostgreSQL | PASS |

| TC-21 | Response field structure | All expected fields | Verified | PASS |

| TC-22 | Malformed JSON | 422 | Automated test | PASS |

| TC-23 | Missing status field | 422 | Automated test | PASS |

| TC-24 | Unsupported HTTP method | 405 | Automated test | PASS |

| TC-25 | Fixed descending ID ordering | Newest ID first | Automated test | PASS |



\## 3. Features Not Implemented



\- Date-range filtering: Not implemented.

\- Client-selectable sorting: Not implemented.

\- Current sorting: Alert ID descending.

\- Pagination: Limit and offset supported.



Unimplemented features are not treated as failed tests.



\## 4. Automated Test Summary



\- Total tests: 45

\- Passed: 45

\- Failed: 0

\- Warnings: 1



\## 5. Database Verification



A temporary test alert was created using the existing alert service.



\- Alert ID: 1

\- Event ID: 1

\- Rule ID: SENTINELFORGE\_API\_TEST\_001

\- Initial status: open

\- Updated status: acknowledged

\- Final tested status: resolved



PostgreSQL confirmed successful persistence and rejection of invalid transitions.

