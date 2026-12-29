from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


TelemetryOrigin = Literal["synthetic", "operational", "unknown"]


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: str
    timestamp: str
    normalized_timestamp: str
    original_timestamp: str
    original_severity: str | None
    origin: TelemetryOrigin
    source_key: str
    imported_at: str | None
    agent_name: str
    hostname: str | None
    title: str
    severity: str
    rule_id: str | None
    event_code: str | None
    integration: str | None
    source_ip: str | None
    username: str | None
    message: str | None
    mitre_tactic: str | None
    mitre_technique: str | None
    status: str


class AlertDetail(AlertResponse):
    raw_data: dict
    raw_document: dict | None


class AlertPage(BaseModel):
    items: list[AlertResponse]
    next_cursor: int | None


class DashboardSummary(BaseModel):
    severity_counts: dict[str, int]
    origin_counts: dict[TelemetryOrigin, int]
    total_alerts: int
    observed_assets: int
    investigated_alerts: int
    recent_alerts: list[AlertResponse]


class ImportResponse(BaseModel):
    imported: int
    duplicates: int
    failed: int
    errors: list[str]


class AlertAnalysis(BaseModel):
    summary: str
    risk_level: Literal["low", "medium", "high", "critical"]
    assessment: Literal[
        "likely_benign",
        "suspicious",
        "likely_malicious",
        "inconclusive"
    ]
    evidence: list[str]
    possible_benign_explanations: list[str]
    mitre_analysis: str
    investigation_steps: list[str]
    remediation_steps: list[str]
    uncertainties: list[str]


class AnalysisResponse(BaseModel):
    alert_id: int
    provider: str
    model: str
    duration_seconds: float
    analysis: AlertAnalysis



class InvestigationResponse(AnalysisResponse):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
