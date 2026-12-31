"""Pure, deterministic Linux SSH password correlation rule evaluator (Milestone 2/3).

Evaluates CORR-001 (repeated primary password failures) and CORR-002 (qualifying
failure sequence followed by a distinct primary password success) strictly over
validated Linux SSH password records supplied by `TimelineBuildResult`.

Evaluation is limited to synthetic data.
Matches describe observed authentication patterns in ingested findings only —
never confirmed attacks, compromised accounts, or complete endpoint telemetry.
"""

from __future__ import annotations

import hashlib
import json
from bisect import bisect_left
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

from app.services.auth_timeline import AuthTimeline, TimelineBuildResult, TimelineEntry
from app.services.wazuh_time import preserve_utc_nanos

NANOS_PER_SECOND = 1_000_000_000
DEFAULT_MIN_FAILURES = 5
DEFAULT_WINDOW_SECONDS = 300
RULE_VERSION = "2"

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
    checkpoint_covered_from: str | None = None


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
    supporting_event_keys: tuple[str, ...],
    policy: tuple[int, ...],
) -> str:
    payload = json.dumps(
        [
            rule_id, rule_version, origin, source_key,
            destination_host, source_ip, target_account,
            occ_start, occ_end, policy, supporting_event_keys,
        ],
        separators=(",", ":"),
    ).encode("utf-8")
    return f"case:{hashlib.sha256(payload).hexdigest()}"


def _validate_coverage(
    coverage: OccurrenceCoverage,
    timeline_result: TimelineBuildResult,
) -> tuple[list[str], int | None, int | None, int | None, int | None]:
    reasons: list[str] = []
    occ_start: int | None = None
    occ_end: int | None = None
    rec_start: int | None = None
    rec_end: int | None = None

    if coverage.origin == "operational":
        reasons.append("operational_evaluation_disabled")
    elif coverage.origin != "synthetic":
        reasons.append("unsupported_telemetry_origin")
    if not coverage.source_key or (timeline_result.scan_scope is not None
            and timeline_result.scan_scope != (coverage.origin, coverage.source_key)):
        reasons.append("coverage_scope_mismatch")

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

    if occ_start is not None and rec_start is not None and rec_start > occ_start:
        reasons.append("incomplete_receipt_start")
    if timeline_result.occurrence_window is not None and occ_start is not None and occ_end is not None:
        scanned_start, scanned_end = map(_iso_nanos_to_int, timeline_result.occurrence_window)
        if scanned_start > occ_start or scanned_end < occ_end:
            reasons.append("incomplete_occurrence_scan")

    if coverage.scan_truncated or timeline_result.truncated:
        reasons.append("truncated_scan")

    if coverage.window_in_progress:
        reasons.append("ingestion_window_in_progress")

    if coverage.checkpoint_covered_from is None:
        reasons.append("missing_checkpoint_start")
    else:
        try:
            if rec_start is not None and _iso_nanos_to_int(coverage.checkpoint_covered_from) > rec_start:
                reasons.append("incomplete_checkpoint_start")
        except ValueError:
            reasons.append("invalid_checkpoint_start")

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
            and rec.platform == "linux" and rec.auth_role in {"primary_attempt", "ambiguous"}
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
        for entry in timeline.entries if _is_eligible_linux_ssh_primary(entry)
    ]
    primary_entries = sorted(
        ((ts, entry) for ts, entry in primary_entries if occ_start <= ts < occ_end),
        key=lambda pair: (pair[0], pair[1].entry_key),
    )
    failures = [(ts, entry) for ts, entry in primary_entries if entry.outcome == "failure"]
    successes = [(ts, entry) for ts, entry in primary_entries if entry.outcome == "success"]
    failure_times = [ts for ts, _ in failures]
    matches: list[RuleMatch] = []

    def match(burst: list[tuple[int, TimelineEntry]], success: TimelineEntry | None = None) -> RuleMatch:
        entries = [entry for _, entry in burst]
        if success is None:
            rule_id = "CORR-001"
            policy = (min_failures, failure_window_nanos)
            explanation = (
                f"Observed authentication pattern: {len(entries)} distinct Linux SSH password failure records "
                f"within the rolling {failure_window_nanos // NANOS_PER_SECOND}s window."
            )
        else:
            rule_id = "CORR-002"
            policy = (min_failures, failure_window_nanos, followup_window_nanos)
            explanation = (
                f"Observed authentication pattern: {len(entries)} distinct Linux SSH password failure records "
                f"followed by 1 distinct primary password success within "
                f"{followup_window_nanos // NANOS_PER_SECOND}s."
            )
            entries.append(success)
        first = entries[0].event_time_utc_nanos
        last = entries[-1].event_time_utc_nanos
        return RuleMatch(
            match_id=_compute_match_id(
                rule_id, RULE_VERSION, timeline.origin, timeline.source_key, timeline.destination_host,
                timeline.source_ip, timeline.target_account, first, last,
                tuple(entry.entry_key for entry in entries), policy,
            ),
            rule_id=rule_id, rule_version=RULE_VERSION, origin=timeline.origin, source_key=timeline.source_key,
            destination_host=timeline.destination_host, source_ip=timeline.source_ip,
            target_account=timeline.target_account, occurrence_start_utc_nanos=first,
            occurrence_end_utc_nanos=last, observed_failure_records=len(burst),
            observed_success_records=int(success is not None),
            supporting_alert_ids=tuple(sorted({aid for entry in entries for aid in entry.supporting_alert_ids})),
            supporting_finding_ids=tuple(sorted({fid for entry in entries for fid in entry.supporting_finding_ids})),
            coverage_status="complete_ingested_findings_only",
            explanation=explanation + " Not a confirmed attack or account compromise.",
        )

    # Each threshold crossing opens a rolling episode. Later failures in the
    # episode do not change its first match or its supporting event identity.
    qualifying_times: list[int] = []
    qualifying: list[tuple[int, int]] = []
    episode = -1
    for right in range(min_failures - 1, len(failures)):
        left = right - min_failures + 1
        ts = failure_times[right]
        if ts - failure_times[left] > failure_window_nanos:
            continue
        if left == 0 or ts - failure_times[left - 1] > failure_window_nanos:
            episode += 1
            matches.append(match(failures[left:right + 1]))
        qualifying_times.append(ts)
        qualifying.append((right, episode))

    # Look back from each success. Strict comparison excludes tied or future
    # failures. Use the most recent qualifying window and one success per episode.
    followed: set[int] = set()
    for ts, success in successes:
        position = bisect_left(qualifying_times, ts) - 1
        if position < 0 or ts - qualifying_times[position] > followup_window_nanos:
            continue
        right, episode = qualifying[position]
        if episode not in followed:
            followed.add(episode)
            matches.append(match(failures[right - min_failures + 1:right + 1], success))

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
    if any(type(value) is not int or value <= 0 for value in (min_failures, failure_window_seconds, followup_window_seconds)):
        raise ValueError("Rule thresholds and windows must be positive integers")

    def abstain(*reasons: str) -> RuleEvaluationResult:
        return RuleEvaluationResult(
            rule_status="abstained",
            matches=(),
            abstention_reasons=reasons,
            coverage_status="insufficient",
            endpoint_telemetry_completeness="unknown_not_guaranteed",
            operational_evaluation_enabled=False,
            caveat=_NON_COMPROMISE_CAVEAT,
        )

    # Retain the caller argument for compatibility. The operational path must
    # remain closed until coverage and source attestations exist.
    abstentions, occ_start, occ_end, rec_start, rec_end = _validate_coverage(coverage, timeline_result)
    if abstentions or occ_start is None or occ_end is None or rec_start is None or rec_end is None:
        return abstain(*(abstentions or ["invalid_coverage_bounds"]))
    assert coverage.lateness_horizon_seconds is not None
    lateness_nanos = coverage.lateness_horizon_seconds * NANOS_PER_SECOND

    scoped_timelines = [
        tl for tl in timeline_result.timelines
        if tl.origin == coverage.origin and tl.source_key == coverage.source_key
    ]
    seen_events: set[str] = set()
    for tl in scoped_timelines:
        if tl.platform != "linux":
            continue
        for entry in tl.entries:
            try:
                instant = _iso_nanos_to_int(entry.event_time_utc_nanos)
            except (ValueError, AttributeError):
                return abstain("invalid_occurrence_timestamp")
            if not occ_start <= instant < occ_end:
                continue
            if any(issue in _BLOCKING_ENTRY_ISSUES for issue in entry.issues):
                return abstain("unresolved_or_conflicting_evidence")
            if _is_eligible_linux_ssh_primary(entry):
                if entry.entry_key != entry.event_identity_key or entry.entry_key in seen_events:
                    return abstain("conflicting_event_identity")
                seen_events.add(entry.entry_key)
                if not entry.supporting_alert_ids or not entry.supporting_finding_ids:
                    return abstain("missing_supporting_evidence")
            for rec in entry.events:
                if (rec.origin, rec.source_key) != (coverage.origin, coverage.source_key):
                    return abstain("conflicting_evidence_scope")
                try:
                    rec_ts = _iso_nanos_to_int(rec.original_receipt_timestamp or "")
                except ValueError:
                    return abstain("invalid_receipt_timestamp")
                if not rec_start <= rec_ts < rec_end:
                    return abstain("event_outside_receipt_bounds")
                if _is_eligible_linux_ssh_primary(entry) and not 0 <= rec_ts - instant <= lateness_nanos:
                    return abstain("observed_lateness_outside_coverage")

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
        matches=tuple(sorted(matches, key=lambda match: (match.occurrence_end_utc_nanos, match.rule_id, match.match_id))),
        abstention_reasons=(),
        coverage_status="complete_ingested_findings_only",
        endpoint_telemetry_completeness="unknown_not_guaranteed",
        operational_evaluation_enabled=False,
        caveat=_NON_COMPROMISE_CAVEAT,
    )
