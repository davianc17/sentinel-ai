import httpx
from app.services.analyzer import analyze_alert
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from app.models import Investigation
from app.schemas import InvestigationResponse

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


@router.get("", response_model=list[AlertResponse])
def get_alerts(
    severity: str | None = None,
    agent_name: str | None = None,
    db: Session = Depends(get_db)
):
    query = select(Alert)

    if severity:
        query = query.where(
            Alert.severity == severity.lower()
        )

    if agent_name:
        query = query.where(
            Alert.agent_name == agent_name
        )

    query = query.order_by(Alert.timestamp.desc())

    return db.scalars(query).all()


@router.post("/import", response_model=ImportResponse)
def import_alerts(
    documents: list[dict],
    db: Session = Depends(get_db)
):
    imported = 0
    duplicates = 0
    failed = 0
    errors = []

    for index, document in enumerate(documents):
        try:
            normalized = normalize_alert(document)

            existing = db.scalar(
                select(Alert).where(
                    Alert.event_id == normalized["event_id"]
                )
            )

            if existing:
                duplicates += 1
                continue

            alert = Alert(**normalized)
            db.add(alert)
            db.commit()

            imported += 1

        except IntegrityError:
            db.rollback()
            failed += 1
            errors.append(
                f"Document {index + 1}: database constraint violation"
            )

        except Exception:
            db.rollback()
            failed += 1
            errors.append(
                f"Document {index + 1}: import failed"
            )

    return {
        "imported": imported,
        "duplicates": duplicates,
        "failed": failed,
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

    try:
        result = analyze_alert(alert)

    except httpx.TimeoutException:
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
        analysis=result.analysis.model_dump()
    )

    try:
        db.add(investigation)
        db.commit()
        db.refresh(investigation)
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Failed to save investigation"
        )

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
