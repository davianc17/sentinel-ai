"""Deterministic, read-only authentication event extraction from normalized alerts.

This module extracts structured authentication evidence without calling AI models,
modifying the database, or evaluating correlation rules. Missing, ambiguous, or
conflicting fields are flagged explicitly so future threshold rules never invent
entity values or treat event records as authenticated attempt identities.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Literal

from app.models import Alert
from app.services.normalizer import get_nested
from app.services.wazuh_time import preserve_utc_nanos

FieldStatus = Literal["resolved", "missing", "ambiguous", "conflicting"]
AuthOutcome = Literal["failure", "success", "unknown"]
Platform = Literal["windows", "linux", "unknown"]
IdentityStatus = FieldStatus


@dataclass(frozen=True)
class ExtractedField:
    value: str | None
    source_field: str | None
    status: FieldStatus
    candidates: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuthEventRecord:
    alert_id: int
    origin: str
    source_key: str
    finding_event_id: str
    is_auth_event: bool
    platform: Platform
    outcome: AuthOutcome
    outcome_source: str | None
    outcome_reason: str
    event_time_utc_nanos: str | None
    event_time_source: str | None
    normalized_timestamp: str
    destination_host: ExtractedField
    source_ip: ExtractedField
    target_account: ExtractedField
    event_identity_key: str | None
    event_identity_basis: str | None
    event_identity_status: IdentityStatus
    issues: tuple[str, ...]
    provenance: dict[str, str | None]


def _clean_text(value: object) -> str | None:
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or None
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return None


def _normalize_host(value: str) -> str:
    # Lowercase and strip trailing FQDN dot so comparisons are consistent.
    return value.strip().rstrip(".").lower()


def _extract_distinct_field(
    candidates: list[tuple[str, object]],
    normalizer,
    *,
    allow_integer: bool = False,
) -> ExtractedField:
    seen: list[tuple[str, str]] = []
    invalid = False
    for path, raw_val in candidates:
        if raw_val is None:
            continue
        text = _clean_text(raw_val) if allow_integer or isinstance(raw_val, str) else None
        if text is None:
            invalid = True
            continue
        norm = normalizer(text)
        if norm:
            seen.append((path, norm))
        else:
            invalid = True

    unique_values = tuple(dict.fromkeys(val for _, val in seen))
    if len(unique_values) > 1:
        return ExtractedField(
            value=None,
            source_field=None,
            status="conflicting",
            candidates=unique_values,
        )
    if invalid:
        return ExtractedField(None, None, "ambiguous", unique_values)
    if not seen:
        return ExtractedField(None, None, "missing")
    return ExtractedField(
        value=unique_values[0],
        source_field=seen[0][0],
        status="resolved",
        candidates=unique_values,
    )


def _extract_source_ip(raw: dict, fallback_ip: str | None) -> ExtractedField:
    candidates = [
        ("source.ip", get_nested(raw, "source.ip")),
        ("client.ip", get_nested(raw, "client.ip")),
    ]
    if all(value is None for _, value in candidates):
        candidates.append(("alert.source_ip", fallback_ip))
    valid: list[tuple[str, str]] = []
    invalid: list[str] = []

    for path, raw_val in candidates:
        if raw_val is None:
            continue
        if not isinstance(raw_val, str) or not raw_val.strip() or "%" in raw_val:
            invalid.append("<invalid IP field>")
            continue
        text = raw_val.strip()
        try:
            address = ip_address(text)
            if address.is_unspecified:
                raise ValueError
            canonical = str(getattr(address, "ipv4_mapped", None) or address)
        except ValueError:
            invalid.append(text)
            continue
        valid.append((path, canonical))

    if invalid and not valid:
        return ExtractedField(
            value=None,
            source_field=None,
            status="ambiguous",
            candidates=tuple(dict.fromkeys(invalid)),
        )
    if not valid:
        return ExtractedField(None, None, "missing")

    unique_valid = tuple(dict.fromkeys(val for _, val in valid))
    if len(unique_valid) > 1:
        return ExtractedField(
            value=None,
            source_field=None,
            status="conflicting",
            candidates=unique_valid,
        )
    if invalid:
        return ExtractedField(
            value=None,
            source_field=None,
            status="ambiguous",
            candidates=unique_valid + tuple(dict.fromkeys(invalid)),
        )
    return ExtractedField(
        value=unique_valid[0],
        source_field=valid[0][0],
        status="resolved",
        candidates=unique_valid,
    )


def _extract_destination_host(raw: dict, alert: Alert) -> ExtractedField:
    # The host reported by the log may differ from the Wazuh collector.
    names = _extract_distinct_field([
        ("host.name", get_nested(raw, "host.name")),
        ("host.hostname", get_nested(raw, "host.hostname")),
        ("winlog.computer_name", get_nested(raw, "winlog.computer_name")),
        ("data.win.system.computer", get_nested(raw, "data.win.system.computer")),
    ], lambda value: _normalize_host(value) if re.fullmatch(
        r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*\.?", value
    ) else None)
    if names.status in {"ambiguous", "conflicting"}:
        return names
    host_id = get_nested(raw, "host.id")
    if host_id is not None:
        if not isinstance(host_id, str) or not host_id.strip() or host_id.strip() == "-":
            return ExtractedField(None, None, "ambiguous", names.candidates)
        return ExtractedField(f"host-id:{host_id.strip()}", "host.id", "resolved", names.candidates)
    if names.value is not None and "." in names.value and not names.value.replace(".", "").isdigit():
        return names
    if names.status == "resolved" or alert.agent_name or alert.hostname:
        return ExtractedField(None, None, "ambiguous", names.candidates)
    return names


def _extract_target_account(raw: dict, alert: Alert, platform: Platform) -> ExtractedField:
    if platform == "windows":
        domain = _extract_distinct_field([
            ("user.target.domain", get_nested(raw, "user.target.domain")),
            ("winlog.event_data.TargetDomainName", get_nested(raw, "winlog.event_data.TargetDomainName")),
        ], lambda value: value.lower() if value != "-" and not any(c in value for c in "\\@:") else None)
        if domain.status in {"conflicting", "ambiguous"}:
            return domain

        def qualify(value: str) -> str | None:
            value = value.lower()
            if value == "-" or ":" in value:
                return None
            if "\\" in value:
                parts = value.split("\\")
                if len(parts) != 2 or not all(parts) or "@" in value:
                    return None
                if domain.value is not None and parts[0] != domain.value:
                    return None
                return value
            if "@" in value:
                parts = value.split("@")
                if len(parts) != 2 or not all(parts) or (domain.value and parts[1] != domain.value):
                    return None
                return value
            return f"{domain.value}\\{value}" if domain.value else None

        return _extract_distinct_field([
            ("user.target.name", get_nested(raw, "user.target.name")),
            ("winlog.event_data.TargetUserName", get_nested(raw, "winlog.event_data.TargetUserName")),
        ], qualify)
    if platform == "linux":
        target = get_nested(raw, "user.target.name")
        if target is not None:
            return _extract_distinct_field([("user.target.name", target)], lambda value: value if value != "-" else None)
        if _integration(raw, alert) in {"sshd", "system-auth"}:
            return _extract_distinct_field([
                ("user.name", get_nested(raw, "user.name")),
            ], lambda value: value if value != "-" else None)
    return ExtractedField(None, None, "missing")


def _integration(raw: dict, alert: Alert) -> str:
    return (_clean_text(get_nested(raw, "wazuh.integration.name")) or _clean_text(alert.integration) or "").lower()


def _detect_platform(raw: dict, alert: Alert) -> Platform:
    integration = _integration(raw, alert)
    if integration == "windows" or integration.startswith("windows-"):
        return "windows"
    if integration in {"linux", "sshd", "system-auth"} or integration.startswith("linux-"):
        return "linux"
    return "unknown"


def _classify_auth_and_outcome(
    raw: dict, alert: Alert, platform: Platform
) -> tuple[bool, AuthOutcome, str | None, str, list[str]]:
    issues: list[str] = []
    event_code = _clean_text(get_nested(raw, "event.code")) or _clean_text(alert.event_code)
    outcome_field = get_nested(raw, "event.outcome")
    raw_outcome = outcome_field.strip().lower() if isinstance(outcome_field, str) else ""
    raw_category = get_nested(raw, "event.category")
    categories: set[str] = set()
    if isinstance(raw_category, str):
        categories.add(raw_category.strip().lower())
    elif isinstance(raw_category, list):
        categories.update(item.strip().lower() for item in raw_category if isinstance(item, str))
    action = (_clean_text(get_nested(raw, "event.action")) or "").lower()

    channel = _windows_channel(raw)
    provider = _extract_distinct_field([
        ("winlog.provider_name", get_nested(raw, "winlog.provider_name")),
        ("data.win.system.providerName", get_nested(raw, "data.win.system.providerName")),
    ], str.lower)
    windows_logon_code = platform == "windows" and event_code in {"4624", "4625"}
    invalid_windows_context = windows_logon_code and (
        (channel.status != "missing" and channel.value != "security")
        or (provider.status != "missing" and provider.value != "microsoft-windows-security-auditing")
    )
    is_windows_auth = windows_logon_code and not invalid_windows_context
    is_structured_auth = (
        is_windows_auth
        or "authentication" in categories
        or (platform != "unknown" and action in {
            "ssh_login",
            "user_login",
            "authentication",
            "pam_authenticate",
            "logon",
            "logon_failed",
        })
    )

    if not is_structured_auth:
        return False, "unknown", None, "No structured authentication indicator present", issues

    code_outcome: AuthOutcome | None = None
    code_source: str | None = None
    if is_windows_auth and event_code == "4625":
        code_outcome = "failure"
        code_source = "event.code=4625"
    elif is_windows_auth and event_code == "4624":
        code_outcome = "success"
        code_source = "event.code=4624"

    explicit_outcome: AuthOutcome | None = None
    if raw_outcome == "failure":
        explicit_outcome = "failure"
    elif raw_outcome == "success":
        explicit_outcome = "success"
    elif outcome_field is not None and raw_outcome != "unknown":
        return True, "unknown", None, "Invalid structured event.outcome", ["unrecognized_event_outcome"]

    if invalid_windows_context:
        return True, "unknown", None, "Windows event channel or provider disagrees with logon code", ["conflicting_windows_context"]

    action_outcome = "failure" if action == "logon_failed" and platform == "windows" else None
    outcomes = {value for value in (code_outcome, explicit_outcome, action_outcome) if value is not None}
    if len(outcomes) > 1:
        issues.append("conflicting_outcome")
        return (
            True,
            "unknown",
            None,
            "Structured outcome sources disagree",
            issues,
        )

    if explicit_outcome is not None:
        return (
            True,
            explicit_outcome,
            "event.outcome",
            f"Structured event.outcome={raw_outcome}",
            issues,
        )

    if code_outcome is not None:
        return (
            True,
            code_outcome,
            code_source,
            f"Structured Windows event code {event_code}",
            issues,
        )

    if action_outcome is not None:
        return True, "failure", "event.action", "Structured Windows logon failure action", issues

    issues.append("missing_outcome")
    return True, "unknown", None, "Structured authentication event lacks explicit outcome", issues


def _extract_event_time(raw: dict) -> tuple[str | None, str | None, list[str]]:
    issues: list[str] = []
    values = []
    for path in ("event.start", "winlog.time_created", "data.win.system.systemTime"):
        value = get_nested(raw, path)
        if value is None:
            continue
        try:
            if not isinstance(value, str):
                raise ValueError
            values.append((preserve_utc_nanos(value), path))
        except ValueError:
            issues.append(f"invalid_timestamp:{path}")
    if len({value for value, _ in values}) > 1:
        issues.append("conflicting_event_timestamps")
    if issues or not values:
        return None, None, issues or ["missing_occurrence_timestamp"]
    time, path = values[0]
    return time, path, issues


def _extract_event_identity(
    raw: dict,
    alert: Alert,
    destination_host: ExtractedField,
    platform: Platform,
    occurrence_time: str | None,
) -> tuple[str | None, str | None, IdentityStatus, list[str]]:
    """Identify a log record or indexed event, independently of its entities."""
    record = _extract_distinct_field([
        ("winlog.record_id", get_nested(raw, "winlog.record_id")),
        ("data.win.system.eventRecordID", get_nested(raw, "data.win.system.eventRecordID")),
    ], lambda value: value.lstrip("0") if value.isascii() and value.isdecimal() else None,
        allow_integer=True)
    channel = _windows_channel(raw)
    index = _identifier(get_nested(raw, "event.index"))
    doc_id = _identifier(get_nested(raw, "event.doc_id"))
    received_id = _identifier(get_nested(raw, "wazuh.event.id"))
    if platform == "windows" and record.value and channel.value and destination_host.value and occurrence_time:
        basis = "windows_record"
        identity = [destination_host.value, channel.value, record.value, occurrence_time]
    elif index and doc_id:
        basis = "event.index+event.doc_id"
        identity = [index, doc_id]
    elif received_id:
        basis = "wazuh.event.id"
        identity = [received_id]
    else:
        status: IdentityStatus = "conflicting" if "conflicting" in {record.status, channel.status} else "missing"
        return None, None, status, ["unresolved_underlying_event_identity"]
    payload = json.dumps([alert.origin, alert.source_key, basis, *identity], separators=(",", ":"))
    return f"evt:{hashlib.sha256(payload.encode()).hexdigest()}", basis, "resolved", []


def _identifier(value: object) -> str | None:
    if isinstance(value, str) and value.strip() and value != "-":
        return value
    return None


def _windows_channel(raw: dict) -> ExtractedField:
    return _extract_distinct_field([
        ("winlog.channel", get_nested(raw, "winlog.channel")),
        ("data.win.system.channel", get_nested(raw, "data.win.system.channel")),
    ], str.lower)


def extract_auth_event(alert: Alert) -> AuthEventRecord:
    raw = alert.raw_data if isinstance(alert.raw_data, dict) else {}
    platform = _detect_platform(raw, alert)
    is_auth, outcome, outcome_source, outcome_reason, issues = _classify_auth_and_outcome(
        raw, alert, platform
    )
    event_time_nanos, event_time_source, time_issues = _extract_event_time(raw)
    issues.extend(time_issues)

    destination_host = _extract_destination_host(raw, alert)
    source_ip = _extract_source_ip(raw, alert.source_ip)
    target_account = _extract_target_account(raw, alert, platform)

    if destination_host.status != "resolved":
        issues.append(f"destination_host_{destination_host.status}")
    if source_ip.status != "resolved":
        issues.append(f"source_ip_{source_ip.status}")
    if target_account.status != "resolved":
        issues.append(f"target_account_{target_account.status}")

    identity_key, identity_basis, identity_status, id_issues = _extract_event_identity(
        raw, alert, destination_host, platform, event_time_nanos
    )
    issues.extend(id_issues)

    provenance = {
        "outcome": outcome_source,
        "event_time": event_time_source,
        "destination_host": destination_host.source_field,
        "source_ip": source_ip.source_field,
        "target_account": target_account.source_field,
        "event_identity": identity_basis,
    }

    return AuthEventRecord(
        alert_id=alert.id,
        origin=alert.origin,
        source_key=alert.source_key,
        finding_event_id=alert.event_id,
        is_auth_event=is_auth,
        platform=platform,
        outcome=outcome,
        outcome_source=outcome_source,
        outcome_reason=outcome_reason,
        event_time_utc_nanos=event_time_nanos,
        event_time_source=event_time_source,
        normalized_timestamp=alert.normalized_timestamp,
        destination_host=destination_host,
        source_ip=source_ip,
        target_account=target_account,
        event_identity_key=identity_key,
        event_identity_basis=identity_basis,
        event_identity_status=identity_status,
        issues=tuple(dict.fromkeys(issues)),
        provenance=provenance,
    )
