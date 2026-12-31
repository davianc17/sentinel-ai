from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import String, case, cast, distinct, func, or_, select, tuple_
from sqlalchemy.orm import Session, defer

from app.database import get_db
from app.models import Alert, Investigation, CorrelationCase, WazuhCheckpoint
from app.schemas import (
    AlertPage,
    AssetsResponse,
    DashboardSummary,
    InvestigationPage,
    TelemetryOrigin,
    WazuhSourceStatus,
)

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
    case_total, case_unreviewed = db.execute(select(
        func.count(CorrelationCase.id),
        func.count(case((CorrelationCase.analyst_disposition == "unreviewed", 1))),
    )).one()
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
        "correlation_cases": case_total,
        "unreviewed_correlation_cases": case_unreviewed,
    }


@router.get("/wazuh-sources", response_model=list[WazuhSourceStatus])
def wazuh_sources(db: Session = Depends(get_db)):
    """Read-only view of persisted Wazuh connector checkpoints. Never contacts Wazuh."""
    rows = db.scalars(
        select(WazuhCheckpoint).options(defer(WazuhCheckpoint.pit_id), defer(WazuhCheckpoint.cursor),
                                        defer(WazuhCheckpoint.query_identity))
        .order_by(WazuhCheckpoint.source_key).limit(50)
    ).all()
    return [
        {
            "source_key": row.source_key,
            "completed_until": row.completed_until,
            "last_success_at": row.last_success_at,
            "newest_finding_at": row.newest_finding_at,
            "window_in_progress": bool(row.window_end),
        }
        for row in rows
    ]


def _classify_platform(has_windows: bool, has_linux: bool) -> str:
    if has_windows and has_linux:
        return "Mixed evidence"
    if has_windows:
        return "Windows"
    if has_linux:
        return "Linux"
    return "Unknown"


@router.get("/assets", response_model=AssetsResponse)
def assets_summary(db: Session = Depends(get_db)):
    integration_lower = func.lower(func.coalesce(Alert.integration, ""))
    message_lower = func.lower(func.coalesce(Alert.message, ""))
    is_windows = or_(
        integration_lower == "windows",
        integration_lower.like("windows-%"),
        integration_lower == "sysmon",
    )
    is_linux = or_(
        integration_lower == "linux",
        integration_lower.like("linux-%"),
        (integration_lower == "system-auth") & or_(
            message_lower.like("%sshd%"),
            message_lower.like("%ssh2%"),
        ),
    )

    aggregates = db.execute(
        select(
            Alert.agent_name,
            func.count().label("total"),
            func.sum(case((Alert.severity.in_(("high", "critical")), 1), else_=0)).label("high"),
            func.max(case((is_windows, 1), else_=0)).label("has_windows"),
            func.max(case((is_linux, 1), else_=0)).label("has_linux"),
        )
        .group_by(Alert.agent_name)
        .order_by(Alert.agent_name)
    ).all()

    if not aggregates:
        return {
            "items": [],
            "total_assets": 0,
            "total_findings": 0,
            "assets_with_high_risk": 0,
        }

    ranked = (
        select(
            Alert.agent_name,
            Alert.id,
            Alert.hostname,
            Alert.title,
            Alert.timestamp,
            Alert.normalized_timestamp,
            func.row_number().over(
                partition_by=Alert.agent_name,
                order_by=alert_order,
            ).label("rn"),
        )
        .subquery()
    )
    latest_rows = {
        row.agent_name: row
        for row in db.execute(select(ranked).where(ranked.c.rn == 1)).all()
    }

    items = []
    total_findings = 0
    assets_with_high_risk = 0
    for row in aggregates:
        latest = latest_rows[row.agent_name]
        high_count = int(row.high or 0)
        total_count = int(row.total)
        total_findings += total_count
        if high_count > 0:
            assets_with_high_risk += 1
        items.append({
            "name": row.agent_name,
            "hostname": latest.hostname,
            "platform": _classify_platform(bool(row.has_windows), bool(row.has_linux)),
            "total": total_count,
            "high": high_count,
            "latest_alert_id": latest.id,
            "latest_title": latest.title,
            "latest_timestamp": latest.timestamp,
            "latest_normalized_timestamp": latest.normalized_timestamp,
        })

    return {
        "items": items,
        "total_assets": len(items),
        "total_findings": total_findings,
        "assets_with_high_risk": assets_with_high_risk,
    }


@router.get("/investigations-page", response_model=InvestigationPage)
def investigations_page(
    limit: int = Query(50, ge=1, le=200),
    cursor: int | None = Query(None, ge=1),
    search: str = Query("", max_length=200),
    db: Session = Depends(get_db),
):
    total_investigations, unique_alerts, average_duration = db.execute(
        select(
            func.count(Investigation.id),
            func.count(distinct(Investigation.alert_id)),
            func.avg(Investigation.duration_seconds),
        )
    ).one()

    risk_expr = func.coalesce(func.json_extract(Investigation.analysis, "$.risk_level"), "")
    assessment_expr = func.coalesce(func.json_extract(Investigation.analysis, "$.assessment"), "")

    query = (
        select(
            Investigation.id,
            Investigation.alert_id,
            Investigation.provider,
            Investigation.model,
            Investigation.duration_seconds,
            Investigation.created_at,
            risk_expr.label("risk_level"),
            assessment_expr.label("assessment"),
            Alert.title.label("alert_title"),
            Alert.agent_name.label("agent_name"),
        )
        .outerjoin(Alert, Alert.id == Investigation.alert_id)
    )

    if search.strip():
        searchable = (
            cast(Investigation.id, String)
            + " " + func.coalesce(Investigation.model, "")
            + " " + assessment_expr
            + " " + risk_expr
            + " " + func.coalesce(Alert.title, "")
            + " " + func.coalesce(Alert.agent_name, "")
        )
        query = query.where(searchable.icontains(search.strip(), autoescape=True))

    if cursor is not None:
        exists = db.scalar(select(Investigation.id).where(Investigation.id == cursor))
        if exists is None:
            raise HTTPException(status_code=400, detail="Invalid investigation cursor")
        query = query.where(Investigation.id < cursor)

    rows = db.execute(query.order_by(Investigation.id.desc()).limit(limit + 1)).all()
    page_rows = rows[:limit]
    return {
        "items": [
            {
                "id": row.id,
                "alert_id": row.alert_id,
                "provider": row.provider,
                "model": row.model,
                "duration_seconds": row.duration_seconds,
                "created_at": row.created_at,
                "risk_level": str(row.risk_level),
                "assessment": str(row.assessment),
                "alert_title": row.alert_title,
                "agent_name": row.agent_name,
            }
            for row in page_rows
        ],
        "next_cursor": page_rows[-1].id if len(rows) > limit else None,
        "total_investigations": int(total_investigations or 0),
        "unique_alerts": int(unique_alerts or 0),
        "average_duration_seconds": float(average_duration or 0.0),
    }
