
import pytest

from backend.parsers.linux_parser import parse_linux_log
from backend.parsers.windows_parser import parse_windows_log


@pytest.fixture
def linux_log():
    return (
        "Dec 17 10:30:00 ubuntu sshd[1234]: "
        "Failed password for admin from 192.168.1.10 "
        "port 51422 ssh2"
    )


@pytest.fixture
def windows_log():
    return """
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


def test_linux_failed_login(linux_log):
    event = parse_linux_log(linux_log)

    assert event is not None
    assert event["source_type"] == "linux"
    assert event["event_type"] == "failed_login"
    assert event["source_ip"] == "192.168.1.10"
    assert event["username"] == "admin"
    assert event["raw_log"] == linux_log


def test_linux_successful_login():
    log = (
        "Dec 17 10:35:00 ubuntu sshd[1234]: "
        "Accepted password for rishi from 192.168.1.15 "
        "port 51422 ssh2"
    )

    event = parse_linux_log(log)

    assert event is not None
    assert event["event_type"] == "successful_login"
    assert event["username"] == "rishi"
    assert event["source_ip"] == "192.168.1.15"


def test_linux_unrecognized_log():
    log = "Dec 17 10:30:00 ubuntu systemd[1]: Started service."

    assert parse_linux_log(log) is None


def test_windows_failed_login(windows_log):
    event = parse_windows_log(windows_log)

    assert event is not None
    assert event["source_type"] == "windows"
    assert event["event_type"] == "failed_login"
    assert event["source_ip"] == "192.168.1.20"
    assert event["username"] == "admin"
    assert event["event_metadata"]["event_id"] == "4625"
    assert event["event_metadata"]["computer"] == "DESKTOP-TEST"


def test_windows_successful_login():
    log = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>4624</EventID>
        <TimeCreated SystemTime="2026-12-17T10:35:00Z"/>
        <Computer>DESKTOP-TEST</Computer>
      </System>
      <EventData>
        <Data Name="TargetUserName">rishi</Data>
        <Data Name="IpAddress">192.168.1.15</Data>
      </EventData>
    </Event>
    """

    event = parse_windows_log(log)

    assert event is not None
    assert event["event_type"] == "successful_login"
    assert event["username"] == "rishi"


def test_windows_unrecognized_event():
    log = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>9999</EventID>
      </System>
    </Event>
    """

    assert parse_windows_log(log) is None


def test_windows_invalid_xml():
    log = "<Event><System><EventID>4625</Event>"

    assert parse_windows_log(log) is None


from datetime import timedelta, timezone


def test_linux_timestamp_normalized_to_utc():
    log = (
        "Dec 17 10:30:00 ubuntu sshd[1234]: "
        "Failed password for admin from 192.168.1.10 port 51422 ssh2"
    )

    source_tz = timezone(timedelta(hours=5, minutes=30))
    event = parse_linux_log(log, source_timezone=source_tz)

    assert event is not None
    assert event["timestamp"].endswith("Z")
    assert "T05:00:00Z" in event["timestamp"]


def test_linux_ipv6_address():
    log = (
        "Dec 17 10:30:00 ubuntu sshd[1234]: "
        "Failed password for admin from 2001:db8::1 port 51422 ssh2"
    )

    event = parse_linux_log(log)

    assert event is not None
    assert event["source_ip"] == "2001:db8::1"


def test_linux_invalid_ip_rejected():
    log = (
        "Dec 17 10:30:00 ubuntu sshd[1234]: "
        "Failed password for admin from invalid-ip port 51422 ssh2"
    )

    assert parse_linux_log(log) is None


def test_linux_invalid_timestamp_returns_none_timestamp():
    log = (
        "Invalid 17 10:30:00 ubuntu sshd[1234]: "
        "Failed password for admin from 192.168.1.10 port 51422 ssh2"
    )

    event = parse_linux_log(log)

    assert event is not None
    assert event["timestamp"] is None

def test_windows_privilege_assignment():
    log = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>4672</EventID>
        <TimeCreated SystemTime="2026-12-17T10:30:00Z"/>
        <Computer>DESKTOP-TEST</Computer>
      </System>
      <EventData>
        <Data Name="SubjectUserName">admin</Data>
        <Data Name="PrivilegeList">SeDebugPrivilege</Data>
      </EventData>
    </Event>
    """

    event = parse_windows_log(log)

    assert event is not None
    assert event["event_type"] == "privilege_assignment"
    assert event["username"] == "admin"
    assert event["event_metadata"]["privilege_list"] == "SeDebugPrivilege"


def test_windows_account_created():
    log = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>4720</EventID>
        <Computer>DESKTOP-TEST</Computer>
      </System>
      <EventData>
        <Data Name="SubjectUserName">administrator</Data>
        <Data Name="TargetUserName">newuser</Data>
      </EventData>
    </Event>
    """

    event = parse_windows_log(log)

    assert event is not None
    assert event["event_type"] == "account_created"
    assert event["username"] == "newuser"
    assert event["event_metadata"]["subject_username"] == "administrator"


def test_windows_group_membership_changed():
    log = """
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>4728</EventID>
        <Computer>DESKTOP-TEST</Computer>
      </System>
      <EventData>
        <Data Name="SubjectUserName">administrator</Data>
        <Data Name="MemberName">newuser</Data>
        <Data Name="TargetUserName">Administrators</Data>
      </EventData>
    </Event>
    """

    event = parse_windows_log(log)

    assert event is not None
    assert event["event_type"] == "group_membership_changed"
    assert event["username"] == "Administrators"
    assert event["event_metadata"]["member_name"] == "newuser"
    assert event["event_metadata"]["subject_username"] == "administrator"