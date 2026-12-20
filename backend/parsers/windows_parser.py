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
            "4688": ("process_creation", "medium"),
            "4672": ("privilege_assignment", "high"),
            "4720": ("account_created", "high"),
            "4728": ("group_membership_changed", "high"),
            "4732": ("group_membership_changed", "high"),
        }

        if event_id not in event_map:
            return None

        event_type, severity = event_map[event_id]

        subject_username = event_data.get("SubjectUserName")
        target_username = event_data.get("TargetUserName")

        # Prefer the affected account where the event identifies one.
        username = target_username or subject_username

        source_ip = event_data.get("IpAddress")

        event_metadata = {
            "event_id": event_id,
            "computer": computer,
            "severity": severity,
        }

        # Preserve actor and target information for investigation.
        if subject_username:
            event_metadata["subject_username"] = subject_username

        if target_username:
            event_metadata["target_username"] = target_username

        if event_id == "4672":
            event_metadata["privilege_list"] = (
                event_data.get("PrivilegeList")
            )

        if event_id in {"4728", "4732"}:
            event_metadata["member_name"] = event_data.get("MemberName")
            event_metadata["group_name"] = target_username

        return {
            "source_type": "windows",
            "event_type": event_type,
            "source_ip": source_ip,
            "destination_ip": None,
            "username": username,
            "raw_log": xml_log,
            "event_metadata": event_metadata,
            "timestamp": event_time,
        }

    except ET.ParseError:
        return None