from typing import Any
from datetime import datetime, timezone
import hashlib
import json


def normalize_timestamp(value: str) -> str:
    try:
        timestamp = datetime.fromisoformat(value)
        if timestamp.utcoffset() is None:
            raise ValueError
        return timestamp.astimezone(timezone.utc).isoformat(
            timespec="microseconds"
        ).replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError):
        raise ValueError("Timestamp must include a valid UTC offset") from None


def normalize_severity(level) -> str:
    value = str(level).lower().strip()
    if value in {"informational", "low", "medium", "high", "critical"}:
        return value
    if not value.isascii() or not value.isdecimal() or len(value) > 2:
        return "unknown"
    number = int(value)
    # Application display bands. The original Wazuh level remains available.
    for upper, band in ((2, "informational"), (5, "low"), (9, "medium"),
                        (12, "high"), (15, "critical")):
        if number <= upper:
            return band
    return "unknown"


def get_nested(data: dict, path: str, default=None):
    current = data

    for key in path.split("."):
        if not isinstance(current, dict):
            return default

        current = current.get(key)

        if current is None:
            return default

    return current


def to_text(value: Any) -> str | None:
    if value is None:
        return None

    if isinstance(value, list):
        return ", ".join(str(item) for item in value)

    return str(value)


def normalize_alert(document: dict) -> dict:
    # Reject non-Unicode strings anywhere in the evidence, including fields
    # that are only read back through the raw JSON detail endpoint.
    json.dumps(document, ensure_ascii=False, allow_nan=False).encode("utf-8")
    source = document.get("_source", document)

    if not isinstance(source, dict):
        raise ValueError("Invalid Wazuh document")

    timestamp = source.get("@timestamp")
    title = get_nested(source, "wazuh.rule.title")
    agent_name = get_nested(source, "wazuh.agent.name")

    if not all(isinstance(value, str) and value.strip()
               for value in (timestamp, title, agent_name)):
        raise ValueError("Missing required Wazuh alert fields")

    normalized_timestamp = normalize_timestamp(timestamp)
    level = get_nested(source, "wazuh.rule.level")
    event_id = get_nested(source, "wazuh.event.id") or document.get("_id")
    if event_id is None or event_id == "":
        event_id = hashlib.sha256(
            json.dumps(source, sort_keys=True).encode()
        ).hexdigest()
    if isinstance(event_id, bool) or not isinstance(event_id, (str, int)):
        raise ValueError("Invalid Wazuh event identifier")

    normalized = {
        "event_id": str(event_id),
        "timestamp": normalized_timestamp,
        "normalized_timestamp": normalized_timestamp,
        "original_timestamp": timestamp,
        "original_severity": to_text(level),
        "agent_name": str(agent_name),
        "hostname": to_text(
            get_nested(source, "host.name")
            or get_nested(source, "wazuh.agent.host.hostname")
        ),
        "title": str(title),
        "severity": normalize_severity(level),
        "rule_id": to_text(
            get_nested(source, "wazuh.rule.id")
        ),
        "event_code": to_text(
            get_nested(source, "event.code")
        ),
        "integration": to_text(
            get_nested(source, "wazuh.integration.name")
        ),
        "source_ip": to_text(
            get_nested(source, "source.ip")
        ),
        "username": to_text(
            get_nested(source, "user.name")
            or get_nested(source, "user.target.name")
        ),
        "message": to_text(
            source.get("message")
            or get_nested(source, "event.original")
            or get_nested(source, "file.path")
        ),
        "mitre_tactic": to_text(
            get_nested(source, "wazuh.rule.mitre.tactic.name")
        ),
        "mitre_technique": to_text(
            get_nested(source, "wazuh.rule.mitre.technique.id")
        ),
        "status": "new",
        "raw_data": source,
        "raw_document": document if "_source" in document else None,
    }
    if len(normalized["event_id"]) > 255 or len(agent_name) > 255 or len(title) > 500:
        raise ValueError("Event identity, agent name, or title exceeds its limit")
    return normalized
