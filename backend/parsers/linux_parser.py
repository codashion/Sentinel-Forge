
import re
from datetime import datetime, timezone
from ipaddress import ip_address


def parse_linux_log(log, source_timezone=timezone.utc):
    """
    Parse supported Linux SSH authentication logs.

    Traditional syslog timestamps do not include a year or timezone.
    The current year and source_timezone are therefore used as defaults.

    Output timestamps are normalized to UTC.
    """

    if not isinstance(log, str) or not log.strip():
        return None

    patterns = [
        (
            r"Failed password for (?:invalid user )?(\S+) from (\S+)",
            "failed_login",
            "medium",
        ),
        (
            r"Accepted password for (\S+) from (\S+)",
            "successful_login",
            "low",
        ),
    ]

    for pattern, event_type, severity in patterns:
        match = re.search(pattern, log)

        if not match:
            continue

        username, source_ip = match.groups()

        # Validate IPv4 or IPv6 address.
        try:
            source_ip = str(ip_address(source_ip))
        except ValueError:
            return None

        # Extract traditional syslog timestamp.
        timestamp_text = " ".join(log.split()[:3])

        try:
            naive_timestamp = datetime.strptime(
                timestamp_text + f" {datetime.now(timezone.utc).year}",
                "%b %d %H:%M:%S %Y",
            )

            localized_timestamp = naive_timestamp.replace(
                tzinfo=source_timezone
            )

            utc_timestamp = localized_timestamp.astimezone(timezone.utc)

        except (ValueError, TypeError):
            utc_timestamp = None

        return {
            "source_type": "linux",
            "event_type": event_type,
            "source_ip": source_ip,
            "destination_ip": None,
            "username": username,
            "raw_log": log,
            "event_metadata": {
                "severity": severity,
                "process": "sshd",
            },
            "timestamp": (
                utc_timestamp.isoformat().replace("+00:00", "Z")
                if utc_timestamp
                else None
            ),
        }

    return None
