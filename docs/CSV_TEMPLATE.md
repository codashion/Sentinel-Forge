

\# SentinelForge CSV Event Ingestion Template



\## Required headers



\- source\_type

\- event\_type

\- source\_ip

\- destination\_ip

\- username

\- severity

\- raw\_log

\- timestamp



All headers must be present. IP address and username values may be empty.



\## Validation rules



\- source\_type: Required, maximum 50 characters.

\- event\_type: Required, maximum 100 characters.

\- source\_ip: Valid IPv4 or IPv6 address, or empty.

\- destination\_ip: Valid IPv4 or IPv6 address, or empty.

\- username: Optional, maximum 100 characters.

\- severity: low, medium, high, or critical.

\- raw\_log: Required.

\- timestamp: ISO 8601 with timezone, for example:

&#x20; 2026-12-18T10:30:00Z



\## File requirements



\- UTF-8 CSV encoding.

\- Maximum file size: 5 MB.

\- First row must contain the required headers.



\## Example



source\_type,event\_type,source\_ip,destination\_ip,username,severity,raw\_log,timestamp

linux,failed\_login,192.168.1.10,,admin,medium,Failed SSH login,2026-12-18T10:30:00Z



\## Response



The API returns:

\- accepted\_rows

\- rejected\_rows

\- row\_errors, including the CSV row number and error message.



