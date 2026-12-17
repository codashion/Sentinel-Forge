
from backend.parsers.linux_parser import parse_linux_log
from backend.parsers.windows_parser import parse_windows_log

# Linux test
linux_log = (
    "Dec 17 10:30:00 ubuntu sshd[1234]: "
    "Failed password for admin from 192.168.1.10 "
    "port 51422 ssh2"
)

linux_event = parse_linux_log(linux_log)

print("LINUX EVENT:")
print(linux_event)

assert linux_event is not None
assert linux_event["event_type"] == "failed_login"
assert linux_event["username"] == "admin"

# Windows test
windows_log = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2026-12-17T10:30:00Z"/>
    <Computer>DESKTOP-TEST</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">admin</Data>
    <Data Name="IpAddress">192.168.1.20</Data>
  </EventData>
</Event>
"""

windows_event = parse_windows_log(windows_log)

print("\nWINDOWS EVENT:")
print(windows_event)

assert windows_event is not None
assert windows_event["event_type"] == "failed_login"
assert windows_event["username"] == "admin"

print("\nBoth parser tests passed!")