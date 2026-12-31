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
from app.services.windows_xml import WindowsEventXml, parse_windows_event_xml

FieldStatus = Literal["resolved", "missing", "ambiguous", "conflicting"]
AuthOutcome = Literal["failure", "success", "unknown"]
AuthRole = Literal["primary_attempt", "companion", "contextual", "excluded", "ambiguous"]
Platform = Literal["windows", "linux", "unknown"]
IdentityStatus = FieldStatus

_EXCLUDED_ACTIONS = frozenset({
    "logout", "logoff", "logged-out", "sudo", "session-open", "session-opened",
    "session_open", "session_opened", "session-close", "session-closed",
    "session_close", "session_closed", "connection-reset", "connection_reset",
    "connection-closed", "connection_closed",
})
_EXCLUDED_EVENT_CODES = frozenset({"4634", "4647"})
_EXCLUDED_TYPES = frozenset({"end"})
_SSH_PROCESSES = frozenset({"sshd", "sshd-session", "sshd-auth"})
_SYSLOG = re.compile(
    r"(?:(?:[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}|"
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[^ ]+) [^ ]+ )?"
    r"(?P<program>[a-z][a-z0-9_-]*)(?:\[(?P<pid>[1-9][0-9]{0,9})\])?: (?P<body>.+)"
)
_SSH_PASSWORD = re.compile(
    r"(?:(?P<failure>Failed password for (?:invalid user )?)|Accepted password for )"
    r"(?P<account>[^\s]+) from (?P<ip>[^\s]+) port (?P<port>[0-9]{1,5}) ssh2(?: \[preauth\])?"
)
_PAM_FAILURE = re.compile(r"pam_unix\((?P<service>sshd|sshd-session|sshd-auth):auth\): authentication failure(?:; (?P<fields>.*))?")
_LINUX_LIFECYCLE = re.compile(
    r"pam_[a-z0-9_]+\((?:[^)]*:session|sudo(?:-i)?:[a-z]+)\): .*|"
    r"(?:Disconnected from|Received disconnect from|Connection (?:closed|reset) by|"
    r"Connection from|Starting session:|Close session:|session (?:opened|closed)|"
    r"User child is on pid|Logout|Logoff)(?:[ :;].*)?"
)


@dataclass(frozen=True)
class LinuxEvidence:
    role: AuthRole
    outcome: AuthOutcome = "unknown"
    account: str | None = None
    address: str | None = None
    process: str | None = None
    pid: str | None = None
    port: int | None = None
    issue: str | None = None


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
    auth_role: AuthRole = "ambiguous"
    logon_type: str | None = None
    activity_id: str | None = None
    mechanism: str | None = None
    target_sid: str | None = None
    process_name: str | None = None
    process_pid: str | None = None
    client_port: int | None = None
    reference_keys: tuple[str, ...] = ()
    occurrence_precision: int = 9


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


def _extract_source_ip(
    raw: dict, fallback_ip: str | None, xml: WindowsEventXml | None = None,
    linux: LinuxEvidence | None = None,
) -> ExtractedField:
    candidates = [
        ("source.ip", get_nested(raw, "source.ip")),
        ("client.ip", get_nested(raw, "client.ip")),
    ]
    if xml is not None and "IpAddress" in xml.event_data:
        candidates.append(("event.original:IpAddress", xml.event_data["IpAddress"]))
    if linux is not None and linux.address is not None:
        candidates.append(("event.original:remote_address", linux.address))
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
            address = getattr(address, "ipv4_mapped", None) or address
            if address.is_unspecified or address.is_loopback:
                raise ValueError
            canonical = str(address)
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


def _extract_destination_host(
    raw: dict, alert: Alert, xml: WindowsEventXml | None = None
) -> ExtractedField:
    # The host reported by the log may differ from the Wazuh collector.
    host_candidates = [
        ("host.name", get_nested(raw, "host.name")),
        ("host.hostname", get_nested(raw, "host.hostname")),
        ("winlog.computer_name", get_nested(raw, "winlog.computer_name")),
        ("data.win.system.computer", get_nested(raw, "data.win.system.computer")),
    ]
    if xml is not None and xml.computer is not None:
        host_candidates.append(("event.original:Computer", xml.computer))
    names = _extract_distinct_field(host_candidates, lambda value: _normalize_host(value) if re.fullmatch(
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


def _extract_target_account(
    raw: dict,
    alert: Alert,
    platform: Platform,
    *,
    xml: WindowsEventXml | None = None,
    linux: LinuxEvidence | None = None,
) -> ExtractedField:
    if platform == "windows":
        domain_candidates = [
            ("user.target.domain", get_nested(raw, "user.target.domain")),
            ("winlog.event_data.TargetDomainName", get_nested(raw, "winlog.event_data.TargetDomainName")),
        ]
        if xml is not None and "TargetDomainName" in xml.event_data:
            domain_candidates.append(("event.original:TargetDomainName", xml.event_data["TargetDomainName"]))
        domain = _extract_distinct_field(
            domain_candidates,
            lambda value: value.lower() if value != "-" and not any(c in value for c in "\\@:") else None,
        )
        if domain.status in {"conflicting", "ambiguous"}:
            return domain

        def qualify(value: str) -> str | None:
            value = value.lower()
            if value == "-" or re.search(r"[\x00-\x20:]", value):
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
                if len(parts) != 2 or not all(parts):
                    return None
                if domain.value and parts[1] != domain.value:
                    return None
                return value
            return f"{domain.value}\\{value}" if domain.value else None

        name_candidates = [
            ("user.target.name", get_nested(raw, "user.target.name")),
            ("winlog.event_data.TargetUserName", get_nested(raw, "winlog.event_data.TargetUserName")),
        ]
        if xml is not None and "TargetUserName" in xml.event_data:
            name_candidates.append(("event.original:TargetUserName", xml.event_data["TargetUserName"]))
        return _extract_distinct_field(name_candidates, qualify)
    if platform == "linux":
        target = get_nested(raw, "user.target.name")
        if linux is not None and linux.role == "companion" and linux.account is None:
            return ExtractedField(None, None, "missing")
        candidates = [("user.target.name", target)]
        if linux is not None and linux.account is not None:
            candidates.append(("event.original:account", linux.account))
        # PAM user.name, user.id, uid/euid, and ruser may refer to the actor.
        if (linux is None or linux.role != "companion") and _integration(raw, alert) in {"sshd", "system-auth"}:
            if target is None or (linux is not None and linux.role == "primary_attempt"):
                candidates.append(("user.name", get_nested(raw, "user.name")))
        return _extract_distinct_field(candidates, lambda value: value if value != "-" and not re.search(r"[\x00-\x20]", value) else None)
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


def _linux_original(raw: dict, integration: str) -> LinuxEvidence | None:
    original = get_nested(raw, "event.original")
    if original is not None and (not isinstance(original, str) or len(original) > 8192 or re.search(r"[\x00-\x1f\x7f]", original)):
        return LinuxEvidence("ambiguous", issue="invalid_linux_original")
    text = original or ""
    header = _SYSLOG.fullmatch(text)
    program = header["program"] if header else None
    pid = header["pid"] if header else None
    body = header["body"] if header else text
    process_field = get_nested(raw, "process.name")
    process = process_field if isinstance(process_field, str) else None
    if program == "sudo" or process == "sudo" or integration == "sudo" or _LINUX_LIFECYCLE.fullmatch(body):
        return LinuxEvidence("excluded")

    password = _SSH_PASSWORD.fullmatch(body)
    pam = _PAM_FAILURE.fullmatch(body)
    if not (password or pam):
        return None
    if pam and process == "pam_unix":
        # This decoder label names the module, not the process in the header.
        process_field = process = None
    if any(name is not None and name not in _SSH_PROCESSES for name in (program, process)):
        return LinuxEvidence("ambiguous", issue="conflicting_linux_process")
    if process_field is not None and (process is None or (program is not None and process != program)):
        return LinuxEvidence("ambiguous", issue="conflicting_linux_process")
    if not (program or process or integration == "sshd" or pam):
        return LinuxEvidence("ambiguous", issue="unresolved_linux_process")
    raw_pid = get_nested(raw, "process.pid")
    normalized_pid = _clean_text(raw_pid)
    if raw_pid is not None and (not re.fullmatch(r"[1-9][0-9]{0,9}", normalized_pid or "")
                                or (pid is not None and normalized_pid != pid)):
        return LinuxEvidence("ambiguous", issue="conflicting_linux_pid")
    if password:
        port = int(password["port"])
        if not 1 <= port <= 65535:
            return LinuxEvidence("ambiguous", issue="invalid_linux_client_port")
        supplied_port = get_nested(raw, "source.port")
        supplied_port_text = _clean_text(supplied_port)
        if supplied_port is not None and (not re.fullmatch(r"[0-9]{1,5}", supplied_port_text or "")
                                          or int(supplied_port_text) != port):
            return LinuxEvidence("ambiguous", issue="conflicting_linux_client_port")
        outcome = "failure" if password["failure"] else "success"
        return LinuxEvidence("primary_attempt", outcome, password["account"], password["ip"], program or process, pid or normalized_pid, port)

    fields = {}
    for item in (pam["fields"] or "").split():
        key, sep, value = item.partition("=")
        if not sep or not re.fullmatch(r"[a-z][a-z0-9_]*", key) or key in fields:
            return LinuxEvidence("ambiguous", issue="invalid_pam_fields")
        fields[key] = value
    # Only the PAM target and reported remote address supply these entities.
    return LinuxEvidence("companion", "failure", fields.get("user") or None, fields.get("rhost") or None,
                         program or process, pid or normalized_pid)


def _is_excluded_lifecycle_event(raw: dict, event_code: str | None) -> bool:
    if event_code in _EXCLUDED_EVENT_CODES:
        return True
    action = (_clean_text(get_nested(raw, "event.action")) or "").lower()
    if action in _EXCLUDED_ACTIONS:
        return True
    raw_types = get_nested(raw, "event.type")
    if isinstance(raw_types, str) and raw_types.strip().lower() in _EXCLUDED_TYPES:
        return True
    if isinstance(raw_types, list) and any(
        isinstance(item, str) and item.strip().lower() in _EXCLUDED_TYPES for item in raw_types
    ):
        return True
    return False


def _extract_logon_type(raw: dict, xml: WindowsEventXml | None) -> ExtractedField:
    candidates = [
        ("winlog.event_data.LogonType", get_nested(raw, "winlog.event_data.LogonType")),
        ("data.win.eventdata.logonType", get_nested(raw, "data.win.eventdata.logonType")),
    ]
    if xml is not None and "LogonType" in xml.event_data:
        candidates.append(("event.original:LogonType", xml.event_data["LogonType"]))
    return _extract_distinct_field(
        candidates,
        lambda value: value if value.isascii() and value.isdecimal() else None,
        allow_integer=True,
    )


def _classify_auth_and_outcome(
    raw: dict, alert: Alert, platform: Platform, xml: WindowsEventXml | None = None,
    linux: LinuxEvidence | None = None,
) -> tuple[bool, AuthOutcome, str | None, str, list[str], AuthRole, str | None, str | None]:
    issues: list[str] = []
    event_code = _clean_text(get_nested(raw, "event.code")) or _clean_text(alert.event_code)
    if platform == "windows":
        codes = _extract_distinct_field([
            ("event.code", get_nested(raw, "event.code") if get_nested(raw, "event.code") is not None else alert.event_code),
            ("winlog.event_id", get_nested(raw, "winlog.event_id")),
            ("data.win.system.eventID", get_nested(raw, "data.win.system.eventID")),
            ("event.original:EventID", xml.event_id if xml else None),
        ], lambda value: value if re.fullmatch(r"[0-9]{1,5}", value) else None, allow_integer=True)
        if codes.status in {"conflicting", "ambiguous"}:
            return True, "unknown", None, "Windows event codes do not agree", ["conflicting_windows_event_code"], "ambiguous", None, None
        event_code = codes.value
    excluded = _is_excluded_lifecycle_event(raw, event_code if platform == "windows" else None)
    if excluded and linux and linux.role in {"primary_attempt", "companion"}:
        return True, "unknown", None, "Original authentication disagrees with lifecycle metadata", ["conflicting_linux_lifecycle"], "ambiguous", None, None
    if excluded or (linux is not None and linux.role == "excluded"):
        return False, "unknown", None, "Lifecycle, sudo, session, or reset event excluded from auth thresholds", issues, "excluded", None, None

    outcome_field = get_nested(raw, "event.outcome")
    raw_outcome = outcome_field.strip().lower() if isinstance(outcome_field, str) else ""
    raw_category = get_nested(raw, "event.category")
    categories: set[str] = set()
    if isinstance(raw_category, str):
        categories.add(raw_category.strip().lower())
    elif isinstance(raw_category, list):
        categories.update(item.strip().lower() for item in raw_category if isinstance(item, str))
    action = (_clean_text(get_nested(raw, "event.action")) or "").lower()

    channel = _windows_channel(raw, xml)
    provider_candidates = [
        ("winlog.provider_name", get_nested(raw, "winlog.provider_name")),
        ("data.win.system.providerName", get_nested(raw, "data.win.system.providerName")),
    ]
    if xml is not None and xml.provider is not None:
        provider_candidates.append(("event.original:Provider", xml.provider))
    provider = _extract_distinct_field(provider_candidates, str.lower)
    windows_logon_code = platform == "windows" and event_code in {"4624", "4625"}
    invalid_windows_context = windows_logon_code and (
        (channel.status != "missing" and channel.value != "security")
        or (provider.status != "missing" and provider.value != "microsoft-windows-security-auditing")
    )
    is_windows_auth = windows_logon_code and not invalid_windows_context
    is_structured_auth = (
        is_windows_auth
        or (linux is not None and linux.role != "excluded")
        or "authentication" in categories
        or (platform != "unknown" and action in {
            "ssh_login",
            "user_login",
            "authentication",
            "pam_authenticate",
            "failed-password",
            "accepted-password",
            "logon",
            "logon_failed",
        })
    )

    if not is_structured_auth:
        return False, "unknown", None, "No structured authentication indicator present", issues, "excluded", None, None

    logon_type_field = _extract_logon_type(raw, xml) if platform == "windows" else ExtractedField(None, None, "missing")
    logon_type = logon_type_field.value
    if platform == "windows" and logon_type_field.status in {"ambiguous", "conflicting"}:
        issues.append(f"logon_type_{logon_type_field.status}")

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
        return True, "unknown", None, "Invalid structured event.outcome", ["unrecognized_event_outcome"], "ambiguous", logon_type, None

    if invalid_windows_context:
        return True, "unknown", None, "Windows event channel or provider disagrees with logon code", ["conflicting_windows_context"], "ambiguous", logon_type, None

    action_outcome = {"logon_failed": "failure"}.get(action) if platform == "windows" else None
    if linux is not None:
        if linux.issue:
            return True, "unknown", None, "Linux evidence is inconsistent or malformed", [linux.issue], "ambiguous", None, None
        action_outcome = {"failed-password": "failure", "accepted-password": "success"}.get(action)
        if (linux.role == "companion" and action_outcome) or (
            linux.role == "primary_attempt" and action in {"pam_authenticate", "pam-auth"}
        ):
            return True, "unknown", None, "Original Linux authentication role disagrees with normalized action", ["conflicting_linux_role"], "ambiguous", None, None
    original_outcome = linux.outcome if linux is not None and linux.outcome != "unknown" else None
    outcomes = {value for value in (code_outcome, explicit_outcome, action_outcome, original_outcome) if value is not None}
    if len(outcomes) > 1:
        issues.append("conflicting_outcome")
        return True, "unknown", None, "Structured outcome sources disagree", issues, "ambiguous", logon_type, None

    final_outcome: AuthOutcome
    final_source: str | None
    final_reason: str
    if explicit_outcome is not None:
        final_outcome, final_source, final_reason = explicit_outcome, "event.outcome", f"Structured event.outcome={raw_outcome}"
    elif code_outcome is not None:
        final_outcome, final_source, final_reason = code_outcome, code_source, f"Structured Windows event code {event_code}"
    elif original_outcome is not None:
        final_outcome, final_source, final_reason = original_outcome, "event.original", "Recognized Linux authentication record"
    elif action_outcome is not None:
        final_outcome, final_source, final_reason = "failure", "event.action", "Structured Windows logon failure action"
    else:
        issues.append("missing_outcome")
        return True, "unknown", None, "Structured authentication event lacks explicit outcome", issues, "ambiguous", logon_type, None

    # Determine role & mechanism using today's lab observations.
    role: AuthRole = "contextual"
    mechanism: str | None = None
    if platform == "windows" and is_windows_auth:
        if event_code == "4624":
            if logon_type == "10":
                role, mechanism = "primary_attempt", "windows_rdp_logon_type_10"
            elif logon_type == "3":
                role, mechanism = "contextual", "windows_network_logon_type_3"
            elif logon_type is not None:
                role, mechanism = "contextual", f"windows_logon_type_{logon_type}"
            else:
                role = "ambiguous"
        elif event_code == "4625":
            if logon_type == "3":
                # Do not infer RDP from Type 3 alone.
                role, mechanism = "primary_attempt", "windows_network_failure_type_3"
            elif logon_type == "10":
                role, mechanism = "primary_attempt", "windows_rdp_failure_type_10"
            elif logon_type is not None:
                role, mechanism = "contextual", f"windows_failure_type_{logon_type}"
            else:
                role = "ambiguous"
    elif linux is not None:
        if linux.role == "companion":
            role, mechanism = "companion", "linux_pam_companion"
            issues.append("pam_companion_event")
        elif linux.role == "primary_attempt":
            role, mechanism = "primary_attempt", "linux_ssh_password"

    return True, final_outcome, final_source, final_reason, issues, role, logon_type, mechanism


def reconcile_occurrence(values: list[tuple[str, str, int]]) -> tuple[str, str, int] | None:
    if not values:
        return None
    reference = max(values, key=lambda value: (value[1] != "event.start", value[2]))
    for time, source, precision in values:
        if time == reference[0]:
            continue
        # WCS event.start is a millisecond date. Accept only its explicit
        # millisecond truncation of the native time, never a time tolerance.
        if (source != "event.start" or precision != 3 or reference[1] == "event.start"
                or reference[2] <= precision or time[:23] != reference[0][:23]):
            return None
    return reference


def _extract_event_time(raw: dict, xml: WindowsEventXml | None = None) -> tuple[str | None, str | None, int, list[str]]:
    issues: list[str] = []
    values = []
    candidates = [
        ("event.start", get_nested(raw, "event.start")),
        ("winlog.time_created", get_nested(raw, "winlog.time_created")),
        ("data.win.system.systemTime", get_nested(raw, "data.win.system.systemTime")),
    ]
    if xml is not None and xml.system_time is not None:
        candidates.append(("event.original:SystemTime", xml.system_time))
    for path, value in candidates:
        if value is None:
            continue
        try:
            if not isinstance(value, str):
                raise ValueError
            time = preserve_utc_nanos(value)
            fraction = re.search(r"[.,]([0-9]+)", value)
            values.append((time, path, len(fraction[1]) if fraction else 0))
        except ValueError:
            issues.append(f"invalid_timestamp:{path}")
    resolved = reconcile_occurrence(values)
    if values and resolved is None:
        issues.append("conflicting_event_timestamps")
    if issues or resolved is None:
        return None, None, 0, issues or ["missing_occurrence_timestamp"]
    return (*resolved, issues)


def _extract_event_identity(
    raw: dict,
    alert: Alert,
    destination_host: ExtractedField,
    platform: Platform,
    occurrence_time: str | None,
    time_source: str | None,
    xml: WindowsEventXml | None = None,
) -> tuple[str | None, str | None, IdentityStatus, tuple[str, ...], list[str]]:
    """Identify a log record or indexed event, independently of its entities.

    Windows `ActivityID` is never used as a unique event identifier.
    """
    record_candidates = [
        ("winlog.record_id", get_nested(raw, "winlog.record_id")),
        ("data.win.system.eventRecordID", get_nested(raw, "data.win.system.eventRecordID")),
    ]
    if xml is not None and xml.event_record_id is not None:
        record_candidates.append(("event.original:EventRecordID", xml.event_record_id))
    record = _extract_distinct_field(
        record_candidates,
        lambda value: value.lstrip("0") if value.isascii() and value.isdecimal() else None,
        allow_integer=True,
    )
    channel = _windows_channel(raw, xml)
    index = _identifier(get_nested(raw, "event.index"))
    doc_id = _identifier(get_nested(raw, "event.doc_id"))
    received_id = _identifier(get_nested(raw, "wazuh.event.id"))

    def key(basis: str, *parts: str) -> str:
        payload = json.dumps([alert.origin, alert.source_key, basis, *parts], separators=(",", ":"))
        return f"evt:{hashlib.sha256(payload.encode()).hexdigest()}"

    references = []
    if index and doc_id:
        references.append((key("event.index+event.doc_id", index, doc_id), "event.index+event.doc_id"))
    if received_id:
        references.append((key("wazuh.event.id", received_id), "wazuh.event.id"))
    aliases = tuple(reference for reference, _ in references)
    if platform == "windows":
        for status in ("conflicting", "ambiguous"):
            if status in {record.status, channel.status}:
                return None, None, status, aliases, ["invalid_windows_record_identity"]
        if record.value and channel.value and destination_host.value and occurrence_time and time_source != "event.start":
            return key("windows_record", destination_host.value, channel.value, record.value, occurrence_time), "windows_record", "resolved", aliases, []
    if references:
        reference, basis = references[0]
        return reference, basis, "resolved", aliases, []
    return None, None, "missing", (), ["unresolved_underlying_event_identity"]


def _identifier(value: object) -> str | None:
    if isinstance(value, str) and value.strip() and value != "-":
        return value
    return None


def _windows_channel(raw: dict, xml: WindowsEventXml | None = None) -> ExtractedField:
    candidates = [
        ("winlog.channel", get_nested(raw, "winlog.channel")),
        ("data.win.system.channel", get_nested(raw, "data.win.system.channel")),
    ]
    if xml is not None and xml.channel is not None:
        candidates.append(("event.original:Channel", xml.channel))
    return _extract_distinct_field(candidates, str.lower)


def _extract_windows_sid(raw: dict, xml: WindowsEventXml | None) -> ExtractedField:
    candidates = [
        ("user.target.id", get_nested(raw, "user.target.id")),
        ("winlog.event_data.TargetUserSid", get_nested(raw, "winlog.event_data.TargetUserSid")),
        ("event.original:TargetUserSid", xml.event_data.get("TargetUserSid") if xml else None),
    ]
    return _extract_distinct_field([
        (path, value) for path, value in candidates
        if not isinstance(value, str) or value.strip().upper() not in {"-", "S-1-0-0"}
    ], _normalize_sid)


def _normalize_sid(value: str) -> str | None:
    value = value.upper()
    if not re.fullmatch(r"S-1-(?:0|[1-9][0-9]{0,14})(?:-(?:0|[1-9][0-9]{0,9})){1,15}", value):
        return None
    authority, *parts = map(int, value.split("-")[2:])
    return value if authority < 2**48 and all(part < 2**32 for part in parts) else None


def extract_auth_event(alert: Alert) -> AuthEventRecord:
    raw = alert.raw_data if isinstance(alert.raw_data, dict) else {}
    platform = _detect_platform(raw, alert)
    xml_result = parse_windows_event_xml(get_nested(raw, "event.original")) if platform == "windows" else None
    xml = xml_result.parsed if xml_result is not None else None
    linux = _linux_original(raw, _integration(raw, alert)) if platform == "linux" else None
    issues: list[str] = []
    if xml_result is not None and xml_result.error is not None:
        issues.append(xml_result.error)

    is_auth, outcome, outcome_source, outcome_reason, cls_issues, auth_role, logon_type, mechanism = (
        _classify_auth_and_outcome(raw, alert, platform, xml, linux)
    )
    issues.extend(cls_issues)
    event_time_nanos, event_time_source, precision, time_issues = _extract_event_time(raw, xml)
    issues.extend(time_issues)

    destination_host = _extract_destination_host(raw, alert, xml)
    source_ip = _extract_source_ip(raw, alert.source_ip, xml, linux)
    target_account = _extract_target_account(
        raw,
        alert,
        platform,
        xml=xml,
        linux=linux,
    )
    sid = _extract_windows_sid(raw, xml) if platform == "windows" else ExtractedField(None, None, "missing")
    if sid.status in {"ambiguous", "conflicting"}:
        issues.append(f"target_sid_{sid.status}")
        target_account = ExtractedField(None, None, sid.status, target_account.candidates)

    if destination_host.status != "resolved":
        issues.append(f"destination_host_{destination_host.status}")
    if source_ip.status != "resolved":
        issues.append(f"source_ip_{source_ip.status}")
    if target_account.status != "resolved":
        issues.append(f"target_account_{target_account.status}")

    identity_key, identity_basis, identity_status, references, id_issues = _extract_event_identity(
        raw, alert, destination_host, platform, event_time_nanos, event_time_source, xml
    )
    issues.extend(id_issues)
    if auth_role == "primary_attempt" and (
        (platform == "windows" and (identity_basis != "windows_record" or (xml_result and xml_result.error)))
        or event_time_nanos is None or identity_status != "resolved"
        or any(field.status != "resolved" for field in (destination_host, source_ip, target_account))
    ):
        auth_role = "ambiguous"
        issues.append("incomplete_primary_evidence")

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
        auth_role=auth_role,
        logon_type=logon_type,
        activity_id=xml.activity_id if xml is not None else None,
        mechanism=mechanism,
        target_sid=sid.value,
        process_name=linux.process if linux else None,
        process_pid=linux.pid if linux else None,
        client_port=linux.port if linux else None,
        occurrence_precision=precision,
        reference_keys=references,
    )
