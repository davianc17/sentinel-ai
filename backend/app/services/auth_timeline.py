"""Build bounded, read-only timelines of authentication-related log events."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session, load_only

from app.models import Alert
from app.services.auth_events import AuthEventRecord, AuthOutcome, extract_auth_event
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

    @property
    def countable_for_threshold(self) -> bool:
        # A log record (including a Windows logon record) is not an attempt ID.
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


def build_auth_timelines(
    records: Iterable[AuthEventRecord],
    *,
    truncated: bool = False,
    window: tuple[str, str] | None = None,
) -> TimelineBuildResult:
    ordered_records = sorted(records, key=lambda rec: (rec.origin, rec.source_key, rec.alert_id))
    excluded_non_auth = 0
    excluded_groups: list[ExcludedEventGroup] = []
    by_event: dict[tuple[str, str, str], list[AuthEventRecord]] = defaultdict(list)
    entries_by_scope: dict[tuple[str, str, str, str, str, str], list[TimelineEntry]] = defaultdict(list)

    # Group evidence before choosing the entity scope or applying the exact
    # window. A contradictory finding for the same event cannot form a second timeline.
    for rec in ordered_records:
        key = rec.event_identity_key or f"unresolved-alert:{rec.alert_id}"
        by_event[(rec.origin, rec.source_key, key)].append(rec)

    for (origin, source, key), candidates in by_event.items():
        excluded_non_auth += sum(not rec.is_auth_event for rec in candidates)
        if not any(rec.is_auth_event for rec in candidates):
            continue
        group = tuple(candidates)
        times = {rec.event_time_utc_nanos for rec in group if rec.event_time_utc_nanos is not None}
        if window is not None and times and not any(window[0] <= time < window[1] for time in times):
            continue
        if len(times) > 1:
            excluded_groups.append(ExcludedEventGroup(group, "conflicting_occurrence_times"))
            continue
        if not times or any(rec.event_time_utc_nanos is None for rec in group):
            excluded_groups.append(ExcludedEventGroup(group, "missing_or_invalid_occurrence_time"))
            continue
        scopes = {
            (rec.destination_host.value, rec.source_ip.value, rec.target_account.value, rec.platform)
            for rec in group
        }
        if any(host is None or ip is None or account is None for host, ip, account, _ in scopes):
            excluded_groups.append(ExcludedEventGroup(group, "incomplete_entities"))
            continue
        if len(scopes) != 1:
            excluded_groups.append(ExcludedEventGroup(group, "conflicting_entities"))
            continue
        host, ip, account, platform = next(iter(scopes))
        assert host is not None and ip is not None and account is not None
        outcomes = {rec.outcome for rec in group}
        issues = list(dict.fromkeys(issue for rec in group for issue in rec.issues))
        outcome: AuthOutcome = "unknown"
        if len(outcomes) == 1 and all(rec.is_auth_event for rec in group):
            outcome = next(iter(outcomes))
        else:
            issues.append("classification_conflict_across_findings")

        entries_by_scope[(origin, source, host, ip, account, platform)].append(TimelineEntry(
            entry_key=key,
            event_time_utc_nanos=next(iter(times)),
            outcome=outcome,
            event_identity_key=group[0].event_identity_key,
            supporting_alert_ids=tuple(rec.alert_id for rec in group),
            supporting_finding_ids=tuple(rec.finding_event_id for rec in group),
            issues=tuple(dict.fromkeys(issues)),
            events=group,
        ))

    timelines = tuple(
        AuthTimeline(*scope, tuple(sorted(entries, key=lambda entry: (
            entry.event_time_utc_nanos, entry.supporting_alert_ids[0], entry.entry_key,
        ))))
        for scope, entries in sorted(entries_by_scope.items())
    )
    return TimelineBuildResult(timelines, excluded_non_auth, tuple(excluded_groups), truncated, len(ordered_records))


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
            Alert.integration, Alert.event_code, Alert.normalized_timestamp,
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
) -> TimelineBuildResult:
    start = preserve_utc_nanos(start_utc)
    end = preserve_utc_nanos(end_utc)
    if end <= start:
        raise ValueError("end_utc must be after start_utc")
    alerts, truncated = load_auth_candidate_alerts(db, origin=origin, source_key=source_key, max_alerts=max_alerts)
    return build_auth_timelines(
        (extract_auth_event(alert) for alert in alerts), truncated=truncated, window=(start, end),
    )
