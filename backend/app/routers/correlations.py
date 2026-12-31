"""Bounded, paginated API endpoints for deterministic correlation cases."""

import logging
from datetime import datetime, timezone
from typing import Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, defer

from app.database import get_db
from app.models import Alert, CorrelationAssessment, CorrelationCase
from app.schemas import (
    CorrelationAssessmentResponse,
    CorrelationCaseDetail,
    CorrelationCasePage,
    CorrelationCaseSummary,
    CorrelationReviewUpdate,
    TelemetryOrigin,
)
from app.services.auth_events import extract_auth_event
from app.services.correlation_analyzer import analyze_correlation_case
from app.services.correlation_cases import MAX_CASE_EVIDENCE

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
MAX_CASE_ID = 2**63 - 1
MAX_COMPANION_CANDIDATES = 200
MAX_REVIEW_BYTES = 128 * 1024
Disposition = Literal["benign", "suspicious", "confirmed", "inconclusive", "unreviewed"]


async def read_case_review(request: Request) -> CorrelationReviewUpdate:
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(status_code=415, detail="Expected a JSON review")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_REVIEW_BYTES:
            raise HTTPException(status_code=413, detail="Correlation case review is too large")
        data.extend(chunk)
    try:
        return CorrelationReviewUpdate.model_validate_json(data)
    except ValidationError:
        raise HTTPException(status_code=422, detail="Invalid correlation case review") from None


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
    cursor: int | None = Query(None, ge=1, le=MAX_CASE_ID),
    rule_id: Literal["CORR-001", "CORR-002"] | None = None,
    origin: TelemetryOrigin | None = None,
    disposition: Disposition | None = None,
    db: Session = Depends(get_db),
):
    query = select(CorrelationCase).options(defer(CorrelationCase.supporting_alert_ids),
                                           defer(CorrelationCase.supporting_finding_ids))
    if rule_id:
        query = query.where(CorrelationCase.rule_id == rule_id)
    if origin:
        query = query.where(CorrelationCase.origin == origin)
    if disposition:
        query = query.where(CorrelationCase.analyst_disposition == disposition)
    if cursor is not None:
        query = query.where(CorrelationCase.id < cursor)

    rows = db.scalars(query.order_by(CorrelationCase.id.desc()).limit(limit + 1)).all()
    page_rows = rows[:limit]
    return {
        "items": [_serialize_case_summary(row) for row in page_rows],
        "next_cursor": page_rows[-1].id if len(rows) > limit else None,
    }


@router.get("/{case_id}", response_model=CorrelationCaseDetail)
def get_correlation_case(case_id: int = Path(ge=1, le=MAX_CASE_ID), db: Session = Depends(get_db)):
    case = db.get(CorrelationCase, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Correlation case not found")

    stored_alert_ids = case.supporting_alert_ids if isinstance(case.supporting_alert_ids, list) else []
    stored_finding_ids = case.supporting_finding_ids if isinstance(case.supporting_finding_ids, list) else []
    alert_ids = [aid for aid in stored_alert_ids[:MAX_CASE_EVIDENCE] if type(aid) is int and 0 < aid <= MAX_CASE_ID]
    finding_ids = {fid for fid in stored_finding_ids[:MAX_CASE_EVIDENCE] if isinstance(fid, str)}
    pairs = None
    if case.rule_version == "2":
        pairs = {
            aid: fid for aid, fid in zip(stored_alert_ids[:MAX_CASE_EVIDENCE], stored_finding_ids[:MAX_CASE_EVIDENCE])
            if type(aid) is int and isinstance(fid, str)
        }
    evidence_items = []
    evidence_keys: set[str] = set()
    if alert_ids:
        alerts = db.scalars(
            select(Alert)
            .options(defer(Alert.raw_document))
            .where(Alert.id.in_(alert_ids), Alert.origin == case.origin, Alert.source_key == case.source_key)
            .execution_options(yield_per=1)
        )
        for alert in alerts:
            if alert.event_id not in finding_ids or (pairs is not None and pairs.get(alert.id) != alert.event_id):
                continue
            rec = extract_auth_event(alert)
            evidence_keys.update(rec.reference_keys)
            if rec.event_identity_key:
                evidence_keys.add(rec.event_identity_key)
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
    companion_scan_truncated = False
    seen_companions: set[str] = set()
    companion_candidates = db.scalars(
        select(Alert)
        .options(defer(Alert.raw_document))
        .where(
            Alert.origin == case.origin,
            Alert.source_key == case.source_key,
            Alert.id.notin_(alert_ids) if alert_ids else True,
        )
        .order_by(Alert.id.desc())
        .limit(MAX_COMPANION_CANDIDATES + 1)
        .execution_options(yield_per=1)
    )
    for index, alert in enumerate(companion_candidates):
        if index == MAX_COMPANION_CANDIDATES:
            companion_scan_truncated = True
            break
        rec = extract_auth_event(alert)
        if rec.auth_role != "companion" or not rec.event_identity_key:
            continue
        keys = {*rec.reference_keys, rec.event_identity_key}
        if (
            rec.destination_host.value != case.destination_host
            or rec.source_ip.value != case.source_ip
            or rec.target_account.value != case.target_account
        ):
            continue
        if rec.event_time_utc_nanos and (
            case.occurrence_start <= rec.event_time_utc_nanos <= case.occurrence_end
        ) and keys.isdisjoint(evidence_keys) and keys.isdisjoint(seen_companions):
            seen_companions.update(keys)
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
    companion_candidates.close()
    companion_items.sort(
        key=lambda item: (item["event_time_utc_nanos"] or item["normalized_timestamp"], item["alert_id"])
    )

    return {
        **_serialize_case_summary(case),
        "supporting_alert_ids": [item["alert_id"] for item in evidence_items],
        "supporting_finding_ids": [item["finding_event_id"] for item in evidence_items],
        "supporting_evidence": evidence_items,
        "companion_evidence": companion_items,
        "supporting_evidence_incomplete": len(evidence_items) != len(stored_alert_ids)
            or len(evidence_items) != len(stored_finding_ids) or not evidence_items,
        "companion_scan_truncated": companion_scan_truncated,
        "caveat": _CAVEAT,
    }


@router.patch("/{case_id}/review", response_model=CorrelationCaseSummary, openapi_extra={
    "requestBody": {"required": True, "content": {"application/json": {"schema": CorrelationReviewUpdate.model_json_schema()}}},
})
def update_correlation_case_review(
    case_id: int = Path(ge=1, le=MAX_CASE_ID),
    review: CorrelationReviewUpdate = Depends(read_case_review),
    db: Session = Depends(get_db),
):
    case = db.get(CorrelationCase, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Correlation case not found")
    case.analyst_disposition = review.analyst_disposition
    if "analyst_notes" in review.model_fields_set:
        case.analyst_notes = review.analyst_notes
    case.updated_at = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    try:
        db.flush()
        response = _serialize_case_summary(case)
        db.commit()
    except SQLAlchemyError as error:
        db.rollback()
        logger.error("Correlation case review storage failure (%s)", type(error).__name__)
        raise HTTPException(status_code=503, detail="Unable to save correlation case review") from None
    return response


@router.get("/{case_id}/assessments", response_model=list[CorrelationAssessmentResponse])
def list_correlation_assessments(
    case_id: int = Path(ge=1, le=MAX_CASE_ID),
    limit: int = Query(20, ge=1, le=50),
    db: Session = Depends(get_db),
):
    if not db.get(CorrelationCase, case_id):
        raise HTTPException(status_code=404, detail="Correlation case not found")
    rows = db.scalars(
        select(CorrelationAssessment)
        .where(CorrelationAssessment.case_id == case_id)
        .order_by(CorrelationAssessment.id.desc())
        .limit(limit)
    ).all()
    return rows


@router.post("/{case_id}/analyze", response_model=CorrelationAssessmentResponse)
def run_correlation_analysis(
    case_id: int = Path(ge=1, le=MAX_CASE_ID),
    db: Session = Depends(get_db),
):
    case = db.get(CorrelationCase, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Correlation case not found")
    if case.origin != "synthetic":
        raise HTTPException(
            status_code=403,
            detail="New AI analysis is available for synthetic telemetry only",
        )

    detail = get_correlation_case(case_id=case_id, db=db)
    try:
        result = analyze_correlation_case(
            case,
            detail["supporting_evidence"],
            detail["companion_evidence"],
            supporting_incomplete=detail["supporting_evidence_incomplete"],
            companion_truncated=detail["companion_scan_truncated"],
        )
    except (httpx.TimeoutException, TimeoutError):
        raise HTTPException(status_code=504, detail="Local AI analysis timed out") from None
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="Local AI provider unavailable") from None
    except (ValueError, KeyError):
        raise HTTPException(status_code=502, detail="Invalid AI analysis response") from None

    now_iso = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    record = CorrelationAssessment(
        case_id=case.id,
        provider=result.provider,
        model=result.model,
        duration_seconds=result.duration_seconds,
        analysis=result.analysis.model_dump(),
        evidence_snapshot=[item.model_dump() for item in result.evidence_snapshot],
        assessment_schema_version=result.assessment_schema_version,
        prompt_version=result.prompt_version,
        evidence_projection_version=result.evidence_projection_version,
        analysis_timestamp=result.analysis_timestamp.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        created_at=now_iso,
    )
    try:
        db.add(record)
        db.flush()
        response = CorrelationAssessmentResponse.model_validate(record)
        db.commit()
    except SQLAlchemyError as error:
        db.rollback()
        logger.error("Correlation assessment storage failure (%s)", type(error).__name__)
        raise HTTPException(status_code=500, detail="Failed to save correlation assessment") from None
    return response
