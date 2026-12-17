
import re
from datetime import datetime


def parse_linux_log(log):
    patterns = [
        (
            r"Failed password for (?:invalid user )?(\S+) from ([\d.]+)",
            "failed_login",
            "medium"
        ),
        (
            r"Accepted password for (\S+) from ([\d.]+)",
            "successful_login",
            "low"
        )
    ]

    for pattern, event_type, severity in patterns:
        match = re.search(pattern, log)

        if match:
            username, source_ip = match.groups()

            timestamp_text = " ".join(log.split()[:3])

            try:
                timestamp = datetime.strptime(
                    timestamp_text + f" {datetime.now().year}",
                    "%b %d %H:%M:%S %Y"
                )
            except ValueError:
                timestamp = None

            return {
                "source_type": "linux",
                "event_type": event_type,
                "source_ip": source_ip,
                "destination_ip": None,
                "username": username,
                "raw_log": log,
                "event_metadata": {
                    "severity": severity,
                    "process": "sshd"
                },
                "timestamp": (
                    timestamp.isoformat() if timestamp else None
                )
            }

    return None
