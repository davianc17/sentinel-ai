"""Pure, deterministic Linux SSH password correlation rule evaluator (Milestone 2/3).

Evaluates CORR-001 (repeated primary password failures) and CORR-002 (qualifying
failure sequence followed by a distinct primary password success) strictly over
validated Linux SSH password records supplied by `TimelineBuildResult`.

Operational evaluation is disabled by default (`allow_operational=False`).
Matches describe observed authentication patterns in ingested findings only —
never confirmed attacks, compromised accounts, or complete endpoint telemetry.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

from app.services.auth_timeline import AuthTimeline, TimelineBuildResult, TimelineEntry
from app.services.wazuh_time import preserve_utc_nanos

NANOS_PER_SECOND = 1_000_000_000
DEFAULT_MIN_FAILURES = 5
DEFAULT_WINDOW_SECONDS = 300
RULE_VERSION = "1"

_BLOCKING_ENTRY_ISSUES = frozenset({
    "conflicting_outcome",
    "conflicting_windows_context",
    "conflicting_event_timestamps",
    "classification_conflict_across_findings",
    "role_conflict_across_findings",
    "mechanism_or_process_conflict_across_findings",
    "incomplete_primary_evidence",
})

_NON_COMPROMISE_CAVEAT = (
    "Matches reflect observed authentication patterns in ingested findings only. "
    "They do not prove an attack, account compromise, or complete endpoint telemetry."
)


@dataclass(frozen=True)
class OccurrenceCoverage:
    origin: str
    source_key: str
    occurrence_start_utc: str
    occurrence_end_utc: str
    receipt_start_utc: str
    receipt_end_utc: str
    checkpoint_completed_until: str | None
    window_in_progress: bool
    lateness_horizon_seconds: int | None
    lateness_horizon_validated: bool
    scan_truncated: bool


@dataclass(frozen=True)
class RuleMatch:
    match_id: str
    rule_id: Literal["CORR-001", "CORR-002"]
    rule_version: str
    origin: str
    source_key: str
    destination_host: str
    source_ip: str
    target_account: str
    occurrence_start_utc_nanos: str
    occurrence_end_utc_nanos: str
    observed_failure_records: int
    observed_success_records: int
    supporting_alert_ids: tuple[int, ...]
    supporting_finding_ids: tuple[str, ...]
    coverage_status: Literal["complete_ingested_findings_only"]
    explanation: str


@dataclass(frozen=True)
class RuleEvaluationResult:
    rule_status: Literal["evaluated", "abstained"]
    matches: tuple[RuleMatch, ...]
    abstention_reasons: tuple[str, ...]
    coverage_status: Literal["complete_ingested_findings_only", "insufficient"]
    endpoint_telemetry_completeness: Literal["unknown_not_guaranteed"]
    operational_evaluation_enabled: bool
    caveat: str


def _iso_nanos_to_int(value: str) -> int:
    normalized = preserve_utc_nanos(value)
    base_str, frac_str = normalized[:-1].split(".")
    base_dt = datetime.strptime(base_str, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    epoch_seconds = int(base_dt.timestamp())
    return epoch_seconds * NANOS_PER_SECOND + int(frac_str)


def _compute_match_id(
    rule_id: str,
    rule_version: str,
    origin: str,
    source_key: str,
    destination_host: str,
    source_ip: str,
    target_account: str,
    occ_start: str,
    occ_end: str,
    supporting_finding_ids: tuple[str, ...],
) -> str:
    payload = json.dumps(
        [
            rule_id, rule_version, origin, source_key,
            destination_host, source_ip, target_account,
            occ_start, occ_end, list(supporting_finding_ids),
        ],
        separators=(",", ":"),
    ).encode("utf-8")
    return f"case:{hashlib.sha256(payload).hexdigest()}"


def _validate_coverage(
    coverage: OccurrenceCoverage,
    timeline_result: TimelineBuildResult,
    *,
    allow_operational: bool,
) -> tuple[list[str], int | None, int | None, int | None, int | None]:
    reasons: list[str] = []
    occ_start: int | None = None
    occ_end: int | None = None
    rec_start: int | None = None
    rec_end: int | None = None

    if coverage.origin == "operational" and not allow_operational:
        reasons.append("operational_evaluation_disabled")

    try:
        occ_start = _iso_nanos_to_int(coverage.occurrence_start_utc)
        occ_end = _iso_nanos_to_int(coverage.occurrence_end_utc)
        if occ_end <= occ_start:
            reasons.append("invalid_occurrence_bounds")
            occ_start = occ_end = None
    except ValueError:
        reasons.append("invalid_occurrence_bounds")

    try:
        rec_start = _iso_nanos_to_int(coverage.receipt_start_utc)
        rec_end = _iso_nanos_to_int(coverage.receipt_end_utc)
        if rec_end <= rec_start:
            reasons.append("invalid_receipt_bounds")
            rec_start = rec_end = None
    except ValueError:
        reasons.append("invalid_receipt_bounds")

    if coverage.scan_truncated or timeline_result.truncated:
        reasons.append("truncated_scan")

    if coverage.window_in_progress:
        reasons.append("ingestion_window_in_progress")

    if coverage.checkpoint_completed_until is None:
        reasons.append("missing_ingestion_checkpoint")
    else:
        try:
            ckpt = _iso_nanos_to_int(coverage.checkpoint_completed_until)
            if rec_end is not None and ckpt < rec_end:
                reasons.append("incomplete_ingestion_checkpoint")
        except ValueError:
            reasons.append("invalid_ingestion_checkpoint")

    if (
        not coverage.lateness_horizon_validated
        or coverage.lateness_horizon_seconds is None
        or type(coverage.lateness_horizon_seconds) is not int
        or coverage.lateness_horizon_seconds < 0
    ):
        reasons.append("unvalidated_lateness_horizon")
    elif occ_end is not None and rec_end is not None:
        required_receipt_end = occ_end + coverage.lateness_horizon_seconds * NANOS_PER_SECOND
        if rec_end < required_receipt_end:
            reasons.append("insufficient_lateness_coverage")

    for group in timeline_result.excluded_groups:
        if any(
            rec.origin == coverage.origin and rec.source_key == coverage.source_key
            for rec in group.events
        ):
            reasons.append("unresolved_or_conflicting_evidence")
            break

    return list(dict.fromkeys(reasons)), occ_start, occ_end, rec_start, rec_end


def _is_eligible_linux_ssh_primary(entry: TimelineEntry) -> bool:
    if entry.auth_role != "primary_attempt":
        return False
    if entry.outcome not in {"failure", "success"}:
        return False
    if entry.event_identity_key is None:
        return False
    if any(issue in _BLOCKING_ENTRY_ISSUES for issue in entry.issues):
        return False
    if not entry.events:
        return False
    # Strict: never allow mechanism=None into password-specific rules.
    return all(
        rec.platform == "linux" and rec.mechanism == "linux_ssh_password"
        for rec in entry.events
    )


def _evaluate_timeline(
    timeline: AuthTimeline,
    *,
    min_failures: int,
    failure_window_nanos: int,
    followup_window_nanos: int,
    occ_start: int,
    occ_end: int,
) -> list[RuleMatch]:
    if timeline.platform != "linux":
        return []

    primary_entries = [
        (_iso_nanos_to_int(entry.event_time_utc_nanos), entry)
        for entry in timeline.entries
        if _is_eligible_linux_ssh_primary(entry)
    ]
    primary_entries = [
        (ts, entry) for ts, entry in primary_entries
        if occ_start <= ts < occ_end
    ]
    primary_entries.sort(key=lambda pair: (pair[0], pair[1].entry_key))

    failures = [(ts, entry) for ts, entry in primary_entries if entry.outcome == "failure"]
    successes = [(ts, entry) for ts, entry in primary_entries if entry.outcome == "success"]

    if len(failures) < min_failures:
        return []

    matches: list[RuleMatch] = []
    # Emit deterministic, non-overlapping maximal qualifying failure bursts.
    cursor = 0
    while cursor <= len(failures) - min_failures:
        window_end_idx = cursor
        while (
            window_end_idx < len(failures)
            and failures[window_end_idx][0] - failures[cursor][0] <= failure_window_nanos
        ):
            window_end_idx += 1
        burst = failures[cursor:window_end_idx]
        if len(burst) < min_failures:
            cursor += 1
            continue

        fail_entries = [entry for _, entry in burst]
        last_fail_ts = burst[-1][0]
        fail_alert_ids = tuple(sorted({aid for entry in fail_entries for aid in entry.supporting_alert_ids}))
        fail_finding_ids = tuple(sorted({fid for entry in fail_entries for fid in entry.supporting_finding_ids}))
        occ_first = burst[0][1].event_time_utc_nanos
        occ_last = burst[-1][1].event_time_utc_nanos

        matches.append(
            RuleMatch(
                match_id=_compute_match_id(
                    "CORR-001", RULE_VERSION, timeline.origin, timeline.source_key,
                    timeline.destination_host, timeline.source_ip, timeline.target_account,
                    occ_first, occ_last, fail_finding_ids,
                ),
                rule_id="CORR-001",
                rule_version=RULE_VERSION,
                origin=timeline.origin,
                source_key=timeline.source_key,
                destination_host=timeline.destination_host,
                source_ip=timeline.source_ip,
                target_account=timeline.target_account,
                occurrence_start_utc_nanos=occ_first,
                occurrence_end_utc_nanos=occ_last,
                observed_failure_records=len(fail_entries),
                observed_success_records=0,
                supporting_alert_ids=fail_alert_ids,
                supporting_finding_ids=fail_finding_ids,
                coverage_status="complete_ingested_findings_only",
                explanation=(
                    f"Observed authentication pattern: {len(fail_entries)} distinct Linux SSH "
                    f"password failure records within the rolling {failure_window_nanos // NANOS_PER_SECOND}s "
                    f"window. Not a confirmed attack or account compromise."
                ),
            )
        )

        # CORR-002 requires a distinct primary success STRICTLY AFTER the last qualifying failure.
        followup = next(
            (
                (ts, entry) for ts, entry in successes
                if ts > last_fail_ts and ts - last_fail_ts <= followup_window_nanos
            ),
            None,
        )
        if followup is not None:
            succ_entry = followup[1]
            all_alert_ids = tuple(sorted(set(fail_alert_ids) | set(succ_entry.supporting_alert_ids)))
            all_finding_ids = tuple(sorted(set(fail_finding_ids) | set(succ_entry.supporting_finding_ids)))
            matches.append(
                RuleMatch(
                    match_id=_compute_match_id(
                        "CORR-002", RULE_VERSION, timeline.origin, timeline.source_key,
                        timeline.destination_host, timeline.source_ip, timeline.target_account,
                        occ_first, succ_entry.event_time_utc_nanos, all_finding_ids,
                    ),
                    rule_id="CORR-002",
                    rule_version=RULE_VERSION,
                    origin=timeline.origin,
                    source_key=timeline.source_key,
                    destination_host=timeline.destination_host,
                    source_ip=timeline.source_ip,
                    target_account=timeline.target_account,
                    occurrence_start_utc_nanos=occ_first,
                    occurrence_end_utc_nanos=succ_entry.event_time_utc_nanos,
                    observed_failure_records=len(fail_entries),
                    observed_success_records=1,
                    supporting_alert_ids=all_alert_ids,
                    supporting_finding_ids=all_finding_ids,
                    coverage_status="complete_ingested_findings_only",
                    explanation=(
                        f"Observed authentication pattern: {len(fail_entries)} distinct Linux SSH "
                        f"password failure records followed by 1 distinct primary password success "
                        f"within {followup_window_nanos // NANOS_PER_SECOND}s. "
                        f"Not a confirmed attack or account compromise."
                    ),
                )
            )
        cursor = window_end_idx

    return matches


def evaluate_linux_ssh_rules(
    timeline_result: TimelineBuildResult,
    coverage: OccurrenceCoverage,
    *,
    min_failures: int = DEFAULT_MIN_FAILURES,
    failure_window_seconds: int = DEFAULT_WINDOW_SECONDS,
    followup_window_seconds: int = DEFAULT_WINDOW_SECONDS,
    allow_operational: bool = False,
) -> RuleEvaluationResult:
    """Evaluate CORR-001 and CORR-002 deterministically for one source scope."""
    if min_failures < 1 or failure_window_seconds <= 0 or followup_window_seconds <= 0:
        raise ValueError("Rule thresholds and windows must be positive integers")

    abstentions, occ_start, occ_end, rec_start, rec_end = _validate_coverage(
        coverage, timeline_result, allow_operational=allow_operational
    )
    if abstentions or occ_start is None or occ_end is None or rec_start is None or rec_end is None:
        return RuleEvaluationResult(
            rule_status="abstained",
            matches=(),
            abstention_reasons=tuple(abstentions or ("invalid_coverage_bounds",)),
            coverage_status="insufficient",
            endpoint_telemetry_completeness="unknown_not_guaranteed",
            operational_evaluation_enabled=allow_operational,
            caveat=_NON_COMPROMISE_CAVEAT,
        )

    scoped_timelines = [
        tl for tl in timeline_result.timelines
        if tl.origin == coverage.origin and tl.source_key == coverage.source_key
    ]
    for tl in scoped_timelines:
        if tl.platform != "linux":
            continue
        for entry in tl.entries:
            if any(issue in _BLOCKING_ENTRY_ISSUES for issue in entry.issues):
                return RuleEvaluationResult(
                    rule_status="abstained",
                    matches=(),
                    abstention_reasons=("unresolved_or_conflicting_evidence",),
                    coverage_status="insufficient",
                    endpoint_telemetry_completeness="unknown_not_guaranteed",
                    operational_evaluation_enabled=allow_operational,
                    caveat=_NON_COMPROMISE_CAVEAT,
                )
            for rec in entry.events:
                if rec.normalized_timestamp:
                    try:
                        rec_ts = _iso_nanos_to_int(rec.normalized_timestamp)
                    except ValueError:
                        return RuleEvaluationResult(
                            rule_status="abstained",
                            matches=(),
                            abstention_reasons=("invalid_receipt_timestamp",),
                            coverage_status="insufficient",
                            endpoint_telemetry_completeness="unknown_not_guaranteed",
                            operational_evaluation_enabled=allow_operational,
                            caveat=_NON_COMPROMISE_CAVEAT,
                        )
                    if not (rec_start <= rec_ts < rec_end):
                        return RuleEvaluationResult(
                            rule_status="abstained",
                            matches=(),
                            abstention_reasons=("event_outside_receipt_bounds",),
                            coverage_status="insufficient",
                            endpoint_telemetry_completeness="unknown_not_guaranteed",
                            operational_evaluation_enabled=allow_operational,
                            caveat=_NON_COMPROMISE_CAVEAT,
                        )

    matches: list[RuleMatch] = []
    for tl in scoped_timelines:
        matches.extend(
            _evaluate_timeline(
                tl,
                min_failures=min_failures,
                failure_window_nanos=failure_window_seconds * NANOS_PER_SECOND,
                followup_window_nanos=followup_window_seconds * NANOS_PER_SECOND,
                occ_start=occ_start,
                occ_end=occ_end,
            )
        )

    return RuleEvaluationResult(
        rule_status="evaluated",
        matches=tuple(matches),
        abstention_reasons=(),
        coverage_status="complete_ingested_findings_only",
        endpoint_telemetry_completeness="unknown_not_guaranteed",
        operational_evaluation_enabled=allow_operational,
        caveat=_NON_COMPROMISE_CAVEAT,
    )
