"""Build bounded, read-only timelines of authentication-related log events."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from collections.abc import Iterable, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session, load_only

from app.models import Alert
from app.services.auth_events import (
    AccountIdentityMapping,
    AuthEventRecord,
    AuthOutcome,
    AuthRole,
    DeviceIdentityMapping,
    extract_auth_event,
    reconcile_occurrence,
)
from app.services.wazuh_time import preserve_utc_nanos

DEFAULT_MAX_ALERTS = 1000
HARD_MAX_ALERTS = 5000


@dataclass(frozen=True)
class TimelineEntry:
    entry_key: str
    event_time_utc_nanos: str
    outcome: AuthOutcome
    event_identity_key: str | None
    supporting_alert_ids: tuple[int, ...]
    supporting_finding_ids: tuple[str, ...]
    issues: tuple[str, ...]
    events: tuple[AuthEventRecord, ...]
    auth_role: AuthRole = "ambiguous"

    @property
    def countable_for_threshold(self) -> bool:
        # Preserve the existing conservative contract: log records alone
        # are not guaranteed attempt IDs until explicitly verified.
        return False


@dataclass(frozen=True)
class AuthTimeline:
    origin: str
    source_key: str
    destination_host: str
    source_ip: str
    target_account: str
    platform: str
    entries: tuple[TimelineEntry, ...]
    target_sid: str | None = None

    @property
    def primary_failure_record_count(self) -> int:
        return sum(
            1 for entry in self.entries
            if entry.auth_role == "primary_attempt"
            and entry.outcome == "failure"
            and entry.event_identity_key is not None
        )

    @property
    def primary_success_record_count(self) -> int:
        return sum(
            1 for entry in self.entries
            if entry.auth_role == "primary_attempt"
            and entry.outcome == "success"
            and entry.event_identity_key is not None
        )

    @property
    def companion_count(self) -> int:
        return sum(1 for entry in self.entries if entry.auth_role == "companion")

    @property
    def contextual_count(self) -> int:
        return sum(1 for entry in self.entries if entry.auth_role == "contextual")


@dataclass(frozen=True)
class ExcludedEventGroup:
    events: tuple[AuthEventRecord, ...]
    reason: str


@dataclass(frozen=True)
class TimelineBuildResult:
    timelines: tuple[AuthTimeline, ...]
    excluded_non_auth: int
    excluded_groups: tuple[ExcludedEventGroup, ...]
    truncated: bool
    alerts_scanned: int
    scan_scope: tuple[str, str] | None = None
    occurrence_window: tuple[str, str] | None = None


def _group_by_event(records: list[AuthEventRecord]) -> list[list[AuthEventRecord]]:
    # Union only explicit source-scoped record references. Shared PID, port,
    # ActivityID, or account are never aliases. Check native conflicts after union.
    parents = list(range(len(records)))
    owners: dict[tuple[str, str, str], int] = {}

    def root(index: int) -> int:
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    for index, rec in enumerate(records):
        keys = set(rec.reference_keys)
        if rec.event_identity_key is not None:
            keys.add(rec.event_identity_key)
        for key in sorted(keys):
            owner = owners.setdefault((rec.origin, rec.source_key, key), index)
            current, prior = root(index), root(owner)
            parents[max(current, prior)] = min(current, prior)

    groups: dict[int, list[AuthEventRecord]] = defaultdict(list)
    for index, rec in enumerate(records):
        groups[root(index)].append(rec)
    return list(groups.values())


def build_auth_timelines(
    records: Iterable[AuthEventRecord],
    *,
    truncated: bool = False,
    window: tuple[str, str] | None = None,
    scan_scope: tuple[str, str] | None = None,
) -> TimelineBuildResult:
    ordered_records = sorted(records, key=lambda rec: (rec.origin, rec.source_key, rec.alert_id))
    excluded_non_auth = 0
    excluded_groups: list[ExcludedEventGroup] = []
    entries_by_scope: dict[tuple[str, str, str, str, str, str, str], list[TimelineEntry]] = defaultdict(list)

    # Group evidence before choosing the entity scope or applying the exact
    # window. A contradictory finding for the same event cannot form a second timeline.
    for candidates in _group_by_event(ordered_records):
        excluded_non_auth += sum(not rec.is_auth_event for rec in candidates)
        if not any(rec.is_auth_event for rec in candidates):
            continue
        group = tuple(candidates)
        values = [(rec.event_time_utc_nanos, rec.event_time_source, rec.occurrence_precision)
                  for rec in group if rec.event_time_utc_nanos is not None and rec.event_time_source is not None]
        occurrence = reconcile_occurrence(values)
        times = [occurrence[0]] if occurrence else [time for time, _, _ in values]
        if window is not None and times and not any(window[0] <= time < window[1] for time in times):
            continue
        native_keys = {rec.event_identity_key for rec in group if rec.event_identity_basis == "windows_record"}
        if len(native_keys) > 1 or any(rec.event_identity_status in {"ambiguous", "conflicting"} for rec in group):
            excluded_groups.append(ExcludedEventGroup(group, "conflicting_event_identity"))
            continue
        if values and occurrence is None:
            excluded_groups.append(ExcludedEventGroup(group, "conflicting_occurrence_times"))
            continue
        if occurrence is None or len(values) != len(group):
            excluded_groups.append(ExcludedEventGroup(group, "missing_or_invalid_occurrence_time"))
            continue
        scopes = {
            (rec.destination_host.value, rec.source_ip.value, rec.target_account.value, rec.platform, rec.target_sid or "")
            for rec in group
        }
        if any(host is None or ip is None or account is None for host, ip, account, _, _ in scopes):
            excluded_groups.append(ExcludedEventGroup(group, "incomplete_entities"))
            continue
        if len(scopes) != 1:
            excluded_groups.append(ExcludedEventGroup(group, "conflicting_entities"))
            continue
        host, ip, account, platform, sid = next(iter(scopes))
        assert host is not None and ip is not None and account is not None
        outcomes = {rec.outcome for rec in group}
        roles = {rec.auth_role for rec in group}
        issues = list(dict.fromkeys(issue for rec in group for issue in rec.issues))
        outcome: AuthOutcome = "unknown"
        entry_role: AuthRole = "ambiguous"
        inconsistent_context = any(
            len({value for rec in group if (value := getattr(rec, field)) is not None}) > 1
            for field in ("logon_type", "mechanism", "process_name", "process_pid", "client_port")
        )
        if inconsistent_context:
            issues.append("mechanism_or_process_conflict_across_findings")
        elif len(outcomes) == 1 and all(rec.is_auth_event for rec in group):
            outcome = next(iter(outcomes))
            if len(roles) == 1:
                entry_role = next(iter(roles))
            else:
                issues.append("role_conflict_across_findings")
        else:
            issues.append("classification_conflict_across_findings")

        identities = sorted(rec.event_identity_key for rec in group if rec.event_identity_key is not None)
        identity = next(iter(native_keys)) if native_keys else (identities[0] if identities else None)
        origin, source = group[0].origin, group[0].source_key
        entries_by_scope[(origin, source, host, ip, account, platform, sid)].append(TimelineEntry(
            entry_key=identity or f"unresolved-alert:{group[0].alert_id}",
            event_time_utc_nanos=occurrence[0],
            outcome=outcome,
            event_identity_key=identity,
            supporting_alert_ids=tuple(rec.alert_id for rec in group),
            supporting_finding_ids=tuple(rec.finding_event_id for rec in group),
            issues=tuple(dict.fromkeys(issues)),
            events=group,
            auth_role=entry_role,
        ))

    timelines = tuple(
        AuthTimeline(*scope[:-1], tuple(sorted(entries, key=lambda entry: (
            entry.event_time_utc_nanos, entry.supporting_alert_ids[0], entry.entry_key,
        ))), target_sid=scope[-1] or None)
        for scope, entries in sorted(entries_by_scope.items())
    )
    return TimelineBuildResult(timelines, excluded_non_auth, tuple(excluded_groups), truncated,
                               len(ordered_records), scan_scope, window)


def load_auth_candidate_alerts(
    db: Session,
    *,
    origin: str,
    source_key: str,
    max_alerts: int = DEFAULT_MAX_ALERTS,
) -> tuple[list[Alert], bool]:
    """Read one source in its indexed finding order, with an explicit row budget."""
    if type(max_alerts) is not int or not 1 <= max_alerts <= HARD_MAX_ALERTS:
        raise ValueError(f"max_alerts must be an integer between 1 and {HARD_MAX_ALERTS}")
    # normalized_timestamp indexes receipt time. Pruning on it could lose late
    # events, so only scope the SQL by origin/source and apply occurrence bounds in Python.
    query = (
        select(Alert)
        .options(load_only(
            Alert.id, Alert.origin, Alert.source_key, Alert.event_id, Alert.raw_data,
            Alert.integration, Alert.event_code, Alert.normalized_timestamp, Alert.original_timestamp,
            Alert.source_ip, Alert.hostname, Alert.agent_name,
            raiseload=True,
        ))
        .where(Alert.origin == origin, Alert.source_key == source_key)
        .order_by(Alert.event_id)
        .limit(max_alerts + 1)
        .execution_options(autoflush=False)
    )
    rows = list(db.scalars(query))
    return rows[:max_alerts], len(rows) > max_alerts


def build_auth_timelines_from_db(
    db: Session,
    *,
    origin: str,
    source_key: str,
    start_utc: str,
    end_utc: str,
    max_alerts: int = DEFAULT_MAX_ALERTS,
    device_mappings: Sequence[DeviceIdentityMapping] | None = None,
    account_mappings: Sequence[AccountIdentityMapping] | None = None,
) -> TimelineBuildResult:
    start = preserve_utc_nanos(start_utc)
    end = preserve_utc_nanos(end_utc)
    if end <= start:
        raise ValueError("end_utc must be after start_utc")
    alerts, truncated = load_auth_candidate_alerts(db, origin=origin, source_key=source_key, max_alerts=max_alerts)
    return build_auth_timelines(
        (
            extract_auth_event(
                alert,
                device_mappings=device_mappings,
                account_mappings=account_mappings,
            )
            for alert in alerts
        ),
        truncated=truncated,
        window=(start, end),
        scan_scope=(origin, source_key),
    )
