import json
import logging
import math
from datetime import datetime, timezone

import httpx
from app.services.analyzer import analyze_alert
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError
from app.models import Investigation
from app.schemas import AlertReviewUpdate, InvestigationResponse, TelemetryOrigin
from app.routers.alert_queries import alert_list_query, alert_order

from app.database import get_db
from app.models import Alert
from app.schemas import (
    AlertResponse,
    AlertDetail,
    ImportResponse
)
from app.services.normalizer import normalize_alert


router = APIRouter(
    prefix="/api/alerts",
    tags=["Alerts"]
)

logger = logging.getLogger(__name__)
MAX_IMPORT_BYTES = 10 * 1024 * 1024
MAX_IMPORT_DOCUMENTS = 500


async def read_import_batch(request: Request) -> list:
    advertised = request.headers.get("content-length")
    if advertised is not None:
        try:
            size = int(advertised)
        except ValueError:
            raise HTTPException(400, "Invalid Content-Length") from None
        if size < 0:
            raise HTTPException(400, "Invalid Content-Length")
        if size > MAX_IMPORT_BYTES:
            raise HTTPException(413, "Import exceeds the request size limit")

    media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type != "application/json":
        raise HTTPException(415, "Import requires application/json")

    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_IMPORT_BYTES:
            raise HTTPException(413, "Import exceeds the request size limit")
        body.extend(chunk)

    def reject_non_json(_):
        raise ValueError("Non-JSON numeric constant")

    def finite_float(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("Number is outside the supported range")
        return number

    try:
        documents = json.loads(
            body, parse_constant=reject_non_json, parse_float=finite_float
        )
    except (ValueError, RecursionError):
        raise HTTPException(422, "Import body must be a JSON array") from None
    if not isinstance(documents, list) or not documents:
        raise HTTPException(422, "Import body must be a nonempty JSON array")
    if len(documents) > MAX_IMPORT_DOCUMENTS:
        raise HTTPException(413, f"Import exceeds {MAX_IMPORT_DOCUMENTS} documents")
    return documents


@router.get("", response_model=list[AlertResponse])
def get_alerts(
    severity: str | None = None,
    agent_name: str | None = None,
    db: Session = Depends(get_db)
):
    query = alert_list_query

    if severity:
        query = query.where(
            Alert.severity == severity.lower()
        )

    if agent_name:
        query = query.where(
            Alert.agent_name == agent_name
        )

    query = query.order_by(*alert_order)

    return db.scalars(query).all()


@router.post(
    "/import",
    response_model=ImportResponse,
    openapi_extra={"requestBody": {
        "required": True,
        "content": {"application/json": {"schema": {
            "type": "array", "items": {"type": "object"},
            "maxItems": MAX_IMPORT_DOCUMENTS,
        }}},
    }},
)
def import_alerts(
    documents: list = Depends(read_import_batch),
    db: Session = Depends(get_db),
    origin: TelemetryOrigin = "unknown",
    source_key: str = Query("manual", pattern=r"^[a-z0-9][a-z0-9._-]{0,79}$"),
):
    imported = 0
    duplicates = 0
    errors = []
    accepted = []
    imported_at = datetime.now(timezone.utc).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")

    for index, document in enumerate(documents, start=1):
        try:
            if not isinstance(document, dict):
                raise ValueError("Expected a JSON object")
            accepted.append(normalize_alert(document))
        except (ValueError, RecursionError):
            errors.append(f"Document {index}: invalid alert fields")

    try:
        for normalized in accepted:
            statement = insert(Alert).values(
                **normalized, origin=origin, source_key=source_key,
                imported_at=imported_at,
            ).on_conflict_do_nothing(
                index_elements=[Alert.origin, Alert.source_key, Alert.event_id]
            )
            if db.execute(statement).rowcount:
                imported += 1
            else:
                duplicates += 1
        db.commit()
    except SQLAlchemyError as error:
        db.rollback()
        logger.error("Alert import storage failure (%s)", type(error).__name__)
        raise HTTPException(503, "Unable to store alert batch") from None

    return {
        "imported": imported,
        "duplicates": duplicates,
        "failed": len(errors),
        "errors": errors
    }


@router.get("/{alert_id}", response_model=AlertDetail)
def get_alert(
    alert_id: int,
    db: Session = Depends(get_db)
):
    alert = db.get(Alert, alert_id)

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    return alert


@router.patch("/{alert_id}/review", response_model=AlertResponse)
def update_review(alert_id: int, review: AlertReviewUpdate, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.disposition = review.disposition
    alert.analyst_notes = review.analyst_notes
    alert.status = "reviewed"
    try:
        db.commit()
        db.refresh(alert)
    except SQLAlchemyError as error:
        db.rollback()
        logger.error("Alert review storage failure (%s)", type(error).__name__)
        raise HTTPException(status_code=503, detail="Unable to save analyst review") from None
    return alert




@router.post(
    "/{alert_id}/analyze",
    response_model=InvestigationResponse
)
def run_analysis(
    alert_id: int,
    db: Session = Depends(get_db)
):
    alert = db.get(Alert, alert_id)

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    if alert.origin != "synthetic":
        raise HTTPException(
            status_code=403,
            detail="New AI analysis is available for synthetic telemetry only",
        )

    try:
        result = analyze_alert(alert)

    except (httpx.TimeoutException, TimeoutError):
        raise HTTPException(
            status_code=504,
            detail="Local AI analysis timed out"
        )

    except httpx.HTTPError:
        raise HTTPException(
            status_code=503,
            detail="Local AI provider unavailable"
        )

    except (ValueError, KeyError):
        raise HTTPException(
            status_code=502,
            detail="Invalid AI analysis response"
        )

    investigation = Investigation(
        alert_id=alert.id,
        provider=result.provider,
        model=result.model,
        duration_seconds=result.duration_seconds,
        analysis=result.analysis.model_dump(),
        evidence_snapshot=[
            item.model_dump() for item in result.evidence_snapshot
        ] if result.evidence_snapshot is not None else None,
        assessment_schema_version=result.assessment_schema_version,
        prompt_version=result.prompt_version,
        evidence_projection_version=result.evidence_projection_version,
        analysis_timestamp=result.analysis_timestamp.isoformat() if result.analysis_timestamp else None,
    )

    try:
        db.add(investigation)
        db.commit()
        db.refresh(investigation)
    except SQLAlchemyError as error:
        db.rollback()
        logger.error("Investigation storage failure (%s)", type(error).__name__)
        raise HTTPException(
            status_code=500,
            detail="Failed to save investigation"
        ) from None

    return investigation


@router.get(
    "/{alert_id}/investigations",
    response_model=list[InvestigationResponse]
)
def get_investigations(
    alert_id: int,
    db: Session = Depends(get_db)
):
    if not db.get(Alert, alert_id):
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    query = (
        select(Investigation)
        .where(Investigation.alert_id == alert_id)
        .order_by(Investigation.id.desc())
    )

    return db.scalars(query).all()
