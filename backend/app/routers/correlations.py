"""Bounded, paginated API endpoints for deterministic correlation cases."""

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, defer

from app.database import get_db
from app.models import Alert, CorrelationCase
from app.schemas import (
    CorrelationCaseDetail,
    CorrelationCasePage,
    CorrelationCaseSummary,
    CorrelationReviewUpdate,
    TelemetryOrigin,
)
from app.services.auth_events import extract_auth_event

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/correlation-cases", tags=["Correlation Cases"])

_CAVEAT = (
    "Correlation matches describe observed authentication patterns in ingested findings only. "
    "They are not proof of attack, account compromise, or complete endpoint telemetry."
)

RULE_NAMES = {
    "CORR-001": "Repeated SSH password failures",
    "CORR-002": "SSH password failures followed by success",
}


def _serialize_case_summary(case: CorrelationCase) -> dict:
    return {
        "id": case.id,
        "case_key": case.case_key,
        "rule_id": case.rule_id,
        "rule_version": case.rule_version,
        "rule_name": RULE_NAMES.get(case.rule_id, case.rule_id),
        "origin": case.origin,
        "source_key": case.source_key,
        "destination_host": case.destination_host,
        "source_ip": case.source_ip,
        "target_account": case.target_account,
        "occurrence_start": case.occurrence_start,
        "occurrence_end": case.occurrence_end,
        "observed_failure_records": case.observed_failure_records,
        "observed_success_records": case.observed_success_records,
        "coverage_status": case.coverage_status,
        "endpoint_telemetry_completeness": case.endpoint_telemetry_completeness,
        "explanation": case.explanation,
        "analyst_disposition": case.analyst_disposition,
        "analyst_notes": case.analyst_notes,
        "created_at": case.created_at,
        "updated_at": case.updated_at,
    }


@router.get("", response_model=CorrelationCasePage)
def list_correlation_cases(
    limit: int = Query(50, ge=1, le=200),
    cursor: int | None = Query(None, ge=1),
    rule_id: str | None = Query(None, max_length=32),
    origin: TelemetryOrigin | None = None,
    disposition: str | None = Query(None, max_length=30),
    db: Session = Depends(get_db),
):
    query = select(CorrelationCase)
    if rule_id:
        query = query.where(CorrelationCase.rule_id == rule_id.strip().upper())
    if origin:
        query = query.where(CorrelationCase.origin == origin)
    if disposition:
        query = query.where(CorrelationCase.analyst_disposition == disposition.strip().lower())
    if cursor is not None:
        exists = db.scalar(select(CorrelationCase.id).where(CorrelationCase.id == cursor))
        if exists is None:
            raise HTTPException(status_code=400, detail="Invalid correlation case cursor")
        query = query.where(CorrelationCase.id < cursor)

    rows = db.scalars(query.order_by(CorrelationCase.id.desc()).limit(limit + 1)).all()
    page_rows = rows[:limit]
    return {
        "items": [_serialize_case_summary(row) for row in page_rows],
        "next_cursor": page_rows[-1].id if len(rows) > limit else None,
    }


@router.get("/{case_id}", response_model=CorrelationCaseDetail)
def get_correlation_case(case_id: int, db: Session = Depends(get_db)):
    case = db.get(CorrelationCase, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Correlation case not found")

    alert_ids = [aid for aid in (case.supporting_alert_ids or []) if isinstance(aid, int)][:500]
    evidence_items = []
    if alert_ids:
        alerts = db.scalars(
            select(Alert)
            .options(defer(Alert.raw_document))
            .where(Alert.id.in_(alert_ids))
        ).all()
        for alert in alerts:
            rec = extract_auth_event(alert)
            evidence_items.append({
                "alert_id": alert.id,
                "finding_event_id": alert.event_id,
                "origin": alert.origin,
                "source_key": alert.source_key,
                "title": alert.title,
                "agent_name": alert.agent_name,
                "severity": alert.severity,
                "event_time_utc_nanos": rec.event_time_utc_nanos,
                "normalized_timestamp": alert.normalized_timestamp,
                "auth_role": rec.auth_role,
                "outcome": rec.outcome,
                "mechanism": rec.mechanism,
            })
        evidence_items.sort(
            key=lambda item: (item["event_time_utc_nanos"] or item["normalized_timestamp"], item["alert_id"])
        )

    # Load related PAM companion evidence separately (bounded, same scope).
    # Never implies one-to-one pairing with primary records.
    companion_items = []
    companion_candidates = db.scalars(
        select(Alert)
        .options(defer(Alert.raw_document))
        .where(
            Alert.origin == case.origin,
            Alert.source_key == case.source_key,
            Alert.id.notin_(alert_ids) if alert_ids else True,
        )
        .order_by(Alert.id.desc())
        .limit(200)
    ).all()
    for alert in companion_candidates:
        rec = extract_auth_event(alert)
        if rec.auth_role != "companion":
            continue
        if (
            rec.destination_host.value != case.destination_host
            or rec.source_ip.value != case.source_ip
            or rec.target_account.value != case.target_account
        ):
            continue
        if rec.event_time_utc_nanos and (
            case.occurrence_start <= rec.event_time_utc_nanos <= case.occurrence_end
        ):
            companion_items.append({
                "alert_id": alert.id,
                "finding_event_id": alert.event_id,
                "origin": alert.origin,
                "source_key": alert.source_key,
                "title": alert.title,
                "agent_name": alert.agent_name,
                "severity": alert.severity,
                "event_time_utc_nanos": rec.event_time_utc_nanos,
                "normalized_timestamp": alert.normalized_timestamp,
                "auth_role": rec.auth_role,
                "outcome": rec.outcome,
                "mechanism": rec.mechanism,
            })
    companion_items.sort(
        key=lambda item: (item["event_time_utc_nanos"] or item["normalized_timestamp"], item["alert_id"])
    )

    return {
        **_serialize_case_summary(case),
        "supporting_alert_ids": list(case.supporting_alert_ids or []),
        "supporting_finding_ids": list(case.supporting_finding_ids or []),
        "supporting_evidence": evidence_items,
        "companion_evidence": companion_items,
        "caveat": _CAVEAT,
    }


@router.patch("/{case_id}/review", response_model=CorrelationCaseSummary)
def update_correlation_case_review(
    case_id: int,
    review: CorrelationReviewUpdate,
    db: Session = Depends(get_db),
):
    case = db.get(CorrelationCase, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Correlation case not found")
    case.analyst_disposition = review.analyst_disposition
    case.analyst_notes = review.analyst_notes
    case.updated_at = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    try:
        db.commit()
        db.refresh(case)
    except SQLAlchemyError as error:
        db.rollback()
        logger.error("Correlation case review storage failure (%s)", type(error).__name__)
        raise HTTPException(status_code=503, detail="Unable to save correlation case review") from None
    return _serialize_case_summary(case)
