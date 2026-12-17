
import xml.etree.ElementTree as ET


def parse_windows_log(xml_log):
    try:
        root = ET.fromstring(xml_log)

        ns = {
            "e": "http://schemas.microsoft.com/win/2004/08/events/event"
        }

        event_id = root.findtext(
            ".//e:System/e:EventID",
            namespaces=ns
        )

        timestamp = root.find(
            ".//e:System/e:TimeCreated",
            ns
        )

        event_time = (
            timestamp.get("SystemTime") if timestamp is not None else None
        )

        computer = root.findtext(
            ".//e:System/e:Computer",
            namespaces=ns
        )

        event_data = {}

        for item in root.findall(".//e:EventData/e:Data", ns):
            event_data[item.get("Name", "")] = item.text

        event_map = {
            "4624": ("successful_login", "low"),
            "4625": ("failed_login", "medium"),
            "4688": ("process_creation", "medium")
        }

        if event_id not in event_map:
            return None

        event_type, severity = event_map[event_id]

        username = (
            event_data.get("TargetUserName")
            or event_data.get("SubjectUserName")
        )

        source_ip = event_data.get("IpAddress")

        return {
            "source_type": "windows",
            "event_type": event_type,
            "source_ip": source_ip,
            "destination_ip": None,
            "username": username,
            "raw_log": xml_log,
            "event_metadata": {
                "event_id": event_id,
                "computer": computer,
                "severity": severity
            },
            "timestamp": event_time
        }

    except ET.ParseError:
        return None
