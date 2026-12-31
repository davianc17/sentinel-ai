"""Transactional persistence for deterministic correlation cases."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models import CorrelationCase
from app.services.auth_rules import RuleEvaluationResult


@dataclass(frozen=True)
class PersistCasesSummary:
    created: int
    duplicates: int


def _utc_now_text() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def persist_rule_matches(db: Session, result: RuleEvaluationResult) -> PersistCasesSummary:
    """Persist evaluated rule matches atomically and idempotently by `case_key`.

    Existing cases (including analyst disposition and notes) are never overwritten.
    """
    if result.rule_status != "evaluated" or not result.matches:
        return PersistCasesSummary(created=0, duplicates=0)

    now = _utc_now_text()
    created = 0
    duplicates = 0
    try:
        for match in result.matches:
            stmt = insert(CorrelationCase).values(
                case_key=match.match_id,
                rule_id=match.rule_id,
                rule_version=match.rule_version,
                origin=match.origin,
                source_key=match.source_key,
                destination_host=match.destination_host,
                source_ip=match.source_ip,
                target_account=match.target_account,
                occurrence_start=match.occurrence_start_utc_nanos,
                occurrence_end=match.occurrence_end_utc_nanos,
                observed_failure_records=match.observed_failure_records,
                observed_success_records=match.observed_success_records,
                supporting_alert_ids=list(match.supporting_alert_ids),
                supporting_finding_ids=list(match.supporting_finding_ids),
                coverage_status=match.coverage_status,
                endpoint_telemetry_completeness=result.endpoint_telemetry_completeness,
                explanation=match.explanation,
                analyst_disposition="unreviewed",
                analyst_notes=None,
                created_at=now,
                updated_at=now,
            ).on_conflict_do_nothing(index_elements=[CorrelationCase.case_key])
            if db.execute(stmt).rowcount:
                created += 1
            else:
                duplicates += 1
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        raise
    return PersistCasesSummary(created=created, duplicates=duplicates)
