from typing import Any
import hashlib
import json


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
    source = document.get("_source", document)

    if not isinstance(source, dict):
        raise ValueError("Invalid Wazuh document")

    timestamp = source.get("@timestamp")
    title = get_nested(source, "wazuh.rule.title")
    agent_name = get_nested(source, "wazuh.agent.name")

    if not timestamp or not title or not agent_name:
        raise ValueError("Missing required Wazuh alert fields")

    event_id = (
        get_nested(source, "wazuh.event.id")
        or document.get("_id")
        or hashlib.sha256(
            json.dumps(source, sort_keys=True).encode()
        ).hexdigest()
    )

    return {
        "event_id": str(event_id),
        "timestamp": str(timestamp),
        "agent_name": str(agent_name),
        "hostname": to_text(
            get_nested(source, "host.name")
            or get_nested(source, "wazuh.agent.host.hostname")
        ),
        "title": str(title),
        "severity": str(
            get_nested(source, "wazuh.rule.level", "unknown")
        ).lower(),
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
        "raw_data": source
    }
