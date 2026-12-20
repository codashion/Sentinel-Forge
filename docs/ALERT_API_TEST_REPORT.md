\# SentinelForge – Alert API Testing Report



\## 1. Overview



This report documents functional, validation, error-handling, filtering, pagination, and database consistency testing of the SentinelForge Alert REST APIs.



\## 2. Testing Environment



| Component | Details |

|---|---|

| Backend | FastAPI |

| Database | PostgreSQL 16 |

| Automated testing | Pytest |

| Automated test database | SQLite in-memory |

| Live API address | http://127.0.0.1:8001 |

| API documentation | Swagger / OpenAPI |

| API collection | Postman |



\## 3. Endpoints Tested



\- GET /api/alerts

\- GET /api/alerts/{alert\_id}

\- PATCH /api/alerts/{alert\_id}/status



\## 4. Testing Activities



\### 4.1 Retrieval Testing

Verified alert collection retrieval, individual alert retrieval, unknown IDs, and response structures.



\### 4.2 Filtering and Pagination

Verified severity, status, rule ID, source IP, username, combined filters, limit, and offset.



\### 4.3 Status Management

Verified valid transitions, invalid transitions, unsupported statuses, missing alerts, and idempotent updates.



\### 4.4 Error Handling

Verified invalid IDs, invalid pagination, malformed JSON, missing fields, and unsupported HTTP methods through automated tests.



\### 4.5 Database Consistency

Created one temporary test alert using the existing alert service. Verified that status updates were persisted in PostgreSQL and invalid transitions did not modify the record.



\## 5. Test Results



| Test Category | Result |

|---|---|

| Automated test suite | 45 passed |

| Failed automated tests | 0 |

| Warnings | 1 |

| Live collection retrieval | Passed |

| Individual alert retrieval | Passed |

| Filtering | Passed |

| Pagination | Passed |

| Status updates | Passed |

| PostgreSQL persistence | Passed |

| OpenAPI endpoint verification | Passed |

| Postman JSON validation | Passed |



\## 6. HTTP Status Code Verification



| Scenario | Expected Code | Result |

|---|---:|---|

| Successful retrieval | 200 | Passed |

| Successful status update | 200 | Passed |

| Unknown alert | 404 | Passed |

| Invalid alert ID | 422 | Passed |

| Invalid pagination | 422 | Passed |

| Invalid status | 422 | Passed |

| Invalid transition | 409 | Passed |



\## 7. Database Verification



The temporary test alert used:



\- Alert ID: 1

\- Event ID: 1

\- Rule ID: SENTINELFORGE\_API\_TEST\_001



The alert was successfully updated from open to acknowledged and then resolved.



PostgreSQL confirmed the persisted status. An invalid transition and unsupported status request did not modify the record.



Note: Automated tests use an in-memory SQLite database. Live API and persistence checks were performed separately against PostgreSQL.



\## 8. Limitations



\- Date-range filtering is not currently implemented.

\- Client-selectable sorting is not implemented.

\- Alerts are currently sorted by descending alert ID.

\- Automated tests do not independently establish PostgreSQL-specific behaviour; that was checked through live API and SQL queries.



\## 9. Defect Summary



No critical defects were identified during the executed tests.



One automated-test warning remains to be identified and reviewed.



No date-range or custom-sorting defect is reported because these features are outside the current implementation.



\## 10. Conclusion



The implemented SentinelForge Alert APIs passed the executed automated and live integration checks.



Retrieval, filtering, pagination, status management, error handling, and PostgreSQL persistence behaved as expected.



The APIs are ready for the next development stage, subject to final cleanup, documentation review, and warning investigation.

