from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import String, cast, distinct, func, select, tuple_
from sqlalchemy.orm import Session, defer

from app.database import get_db
from app.models import Alert, Investigation
from app.schemas import AlertPage, DashboardSummary, TelemetryOrigin

router = APIRouter(prefix="/api", tags=["Alert queries"])
alert_order = (Alert.normalized_timestamp.desc(), Alert.id.desc())
alert_list_query = select(Alert).options(defer(Alert.raw_data), defer(Alert.raw_document))


@router.get("/alert-page", response_model=AlertPage)
def alert_page(
    limit: int = Query(50, ge=1, le=200),
    cursor: int | None = Query(None, ge=1),
    search: str = Query("", max_length=200),
    severity: str | None = Query(None, max_length=30),
    agent_name: str | None = Query(None, max_length=255),
    origin: TelemetryOrigin | None = None,
    db: Session = Depends(get_db),
):
    query = alert_list_query
    if severity:
        query = query.where(Alert.severity == severity.lower())
    if agent_name:
        query = query.where(Alert.agent_name == agent_name)
    if origin:
        query = query.where(Alert.origin == origin)
    if search.strip():
        fields = (
            Alert.title, Alert.agent_name, Alert.hostname, Alert.username,
            Alert.source_ip, Alert.event_code, Alert.mitre_technique,
            Alert.event_id, cast(Alert.id, String),
        )
        searchable = func.coalesce(fields[0], "")
        for field in fields[1:]:
            searchable = searchable + " " + func.coalesce(field, "")
        query = query.where(searchable.icontains(search.strip(), autoescape=True))
    if cursor is not None:
        anchor = db.execute(
            select(Alert.normalized_timestamp, Alert.id).where(Alert.id == cursor)
        ).one_or_none()
        if anchor is None:
            raise HTTPException(status_code=400, detail="Invalid alert cursor")
        query = query.where(tuple_(Alert.normalized_timestamp, Alert.id) < tuple(anchor))
    rows = db.scalars(query.order_by(*alert_order).limit(limit + 1)).all()
    return {
        "items": rows[:limit],
        "next_cursor": rows[limit - 1].id if len(rows) > limit else None,
    }


@router.get("/alert-agents", response_model=list[str])
def alert_agents(db: Session = Depends(get_db)):
    return db.scalars(select(Alert.agent_name).distinct().order_by(Alert.agent_name)).all()


@router.get("/dashboard", response_model=DashboardSummary)
def dashboard(db: Session = Depends(get_db)):
    severity_counts = Counter()
    origin_counts = Counter()
    groups = db.execute(
        select(Alert.severity, Alert.origin, func.count()).group_by(Alert.severity, Alert.origin)
    )
    for severity, origin, count in groups:
        severity_counts[severity] += count
        origin_counts[origin] += count
    return {
        "severity_counts": dict(severity_counts),
        "origin_counts": dict(origin_counts),
        "total_alerts": sum(severity_counts.values()),
        "observed_assets": db.scalar(select(func.count(distinct(Alert.agent_name)))),
        "investigated_alerts": db.scalar(
            select(func.count(distinct(Investigation.alert_id)))
            .join(Alert, Alert.id == Investigation.alert_id)
        ),
        "recent_alerts": db.scalars(alert_list_query.order_by(*alert_order).limit(5)).all(),
    }
