from pydantic import BaseModel, ConfigDict


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: str
    timestamp: str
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


class ImportResponse(BaseModel):
    imported: int
    duplicates: int
    failed: int
    errors: list[str]


from typing import Literal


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



from datetime import datetime


class InvestigationResponse(AnalysisResponse):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
