from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints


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
    disposition: str | None
    analyst_notes: str | None


class AlertDetail(AlertResponse):
    raw_data: dict
    raw_document: dict | None


class AlertPage(BaseModel):
    items: list[AlertResponse]
    next_cursor: int | None


class AlertReviewUpdate(BaseModel):
    disposition: Literal["benign", "suspicious", "confirmed", "inconclusive", "unreviewed"]
    analyst_notes: str = Field(default="", max_length=10_000)


class DashboardSummary(BaseModel):
    severity_counts: dict[str, int]
    origin_counts: dict[TelemetryOrigin, int]
    total_alerts: int
    observed_assets: int
    investigated_alerts: int
    recent_alerts: list[AlertResponse]
    correlation_cases: int = 0
    unreviewed_correlation_cases: int = 0


class WazuhSourceStatus(BaseModel):
    source_key: str
    completed_until: str | None
    last_success_at: str | None
    newest_finding_at: str | None
    window_in_progress: bool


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


EvidenceId = Annotated[str, StringConstraints(pattern=r"^e[0-9]{2}$")]
AnalysisText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]


class EvidenceItem(BaseModel):
    evidence_id: EvidenceId
    field: str = Field(min_length=1, max_length=120)
    value: str = Field(max_length=1000)
    truncated: bool


class EvidenceClaim(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: AnalysisText
    evidence_ids: list[EvidenceId] = Field(min_length=1, max_length=12)


class StructuredAlertAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal["2"]
    risk_level: Literal["low", "medium", "high", "critical"]
    assessment: Literal["likely_benign", "suspicious", "likely_malicious", "inconclusive"]
    observed_facts: list[EvidenceId] = Field(max_length=12)
    inferred_conclusions: list[EvidenceClaim] = Field(max_length=8)
    hypotheses: list[EvidenceClaim] = Field(max_length=8)
    investigation_steps: list[AnalysisText] = Field(max_length=8)
    recommended_actions: list[AnalysisText] = Field(max_length=8)
    uncertainties: list[AnalysisText] = Field(max_length=8)
    insufficient_evidence: bool


class AnalysisResponse(BaseModel):
    alert_id: int
    provider: str
    model: str
    duration_seconds: float
    analysis: AlertAnalysis | StructuredAlertAnalysis
    evidence_snapshot: list[EvidenceItem] | None = None
    assessment_schema_version: str | None = None
    prompt_version: str | None = None
    evidence_projection_version: str | None = None
    analysis_timestamp: datetime | None = None



class InvestigationResponse(AnalysisResponse):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime


class AssetSummary(BaseModel):
    name: str
    hostname: str | None
    platform: Literal["Windows", "Linux", "Mixed evidence", "Unknown"]
    total: int
    high: int
    latest_alert_id: int
    latest_title: str
    latest_timestamp: str
    latest_normalized_timestamp: str


class AssetsResponse(BaseModel):
    items: list[AssetSummary]
    total_assets: int
    total_findings: int
    assets_with_high_risk: int


class InvestigationSummary(BaseModel):
    id: int
    alert_id: int
    provider: str
    model: str
    duration_seconds: float
    created_at: datetime
    risk_level: str
    assessment: str
    alert_title: str | None
    agent_name: str | None


class InvestigationPage(BaseModel):
    items: list[InvestigationSummary]
    next_cursor: int | None
    total_investigations: int
    unique_alerts: int
    average_duration_seconds: float


class CorrelationCaseSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    case_key: str
    rule_id: str
    rule_version: str
    rule_name: str = ""
    origin: TelemetryOrigin
    source_key: str
    destination_host: str
    source_ip: str
    target_account: str
    occurrence_start: str
    occurrence_end: str
    observed_failure_records: int
    observed_success_records: int
    coverage_status: str
    endpoint_telemetry_completeness: str
    explanation: str
    analyst_disposition: str
    analyst_notes: str | None
    created_at: str
    updated_at: str


class CorrelationCasePage(BaseModel):
    items: list[CorrelationCaseSummary]
    next_cursor: int | None


class CorrelationEvidenceItem(BaseModel):
    alert_id: int
    finding_event_id: str
    origin: TelemetryOrigin
    source_key: str
    title: str
    agent_name: str
    severity: str
    event_time_utc_nanos: str | None
    normalized_timestamp: str
    auth_role: str
    outcome: str
    mechanism: str | None


class CorrelationCaseDetail(CorrelationCaseSummary):
    supporting_alert_ids: list[int]
    supporting_finding_ids: list[str]
    supporting_evidence: list[CorrelationEvidenceItem]
    companion_evidence: list[CorrelationEvidenceItem] = Field(default_factory=list)
    supporting_evidence_incomplete: bool = False
    companion_scan_truncated: bool = False
    caveat: str


class CorrelationReviewUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    analyst_disposition: Literal["benign", "suspicious", "confirmed", "inconclusive", "unreviewed"]
    analyst_notes: str = Field(default="", max_length=10_000)


class CorrelationAssessmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    case_id: int
    provider: str
    model: str
    duration_seconds: float
    analysis: StructuredAlertAnalysis
    evidence_snapshot: list[EvidenceItem]
    assessment_schema_version: str
    prompt_version: str
    evidence_projection_version: str
    analysis_timestamp: str
    created_at: str
