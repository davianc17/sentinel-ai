from sqlalchemy import String, Text, Integer, JSON, Index, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("origin", "source_key", "event_id"),
        Index("ix_alerts_timeline", "normalized_timestamp", "id"),
        Index("ix_alerts_agent_name", "agent_name"),
    )

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )

    event_id: Mapped[str] = mapped_column(String(255))

    timestamp: Mapped[str] = mapped_column(String(100))
    normalized_timestamp: Mapped[str] = mapped_column(String(32), server_default="")
    original_timestamp: Mapped[str] = mapped_column(String(100))
    original_severity: Mapped[str | None] = mapped_column(String(30))
    origin: Mapped[str] = mapped_column(String(16))
    source_key: Mapped[str] = mapped_column(String(80))
    raw_document: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))
    imported_at: Mapped[str | None] = mapped_column(String(32))
    agent_name: Mapped[str] = mapped_column(String(255))
    hostname: Mapped[str | None] = mapped_column(String(255))
    title: Mapped[str] = mapped_column(String(500))
    severity: Mapped[str] = mapped_column(String(30))
    rule_id: Mapped[str | None] = mapped_column(String(100))
    event_code: Mapped[str | None] = mapped_column(String(50))
    integration: Mapped[str | None] = mapped_column(String(100))
    source_ip: Mapped[str | None] = mapped_column(String(100))
    username: Mapped[str | None] = mapped_column(String(255))
    message: Mapped[str | None] = mapped_column(Text)

    mitre_tactic: Mapped[str | None] = mapped_column(String(255))
    mitre_technique: Mapped[str | None] = mapped_column(String(255))

    status: Mapped[str] = mapped_column(
        String(30), default="new"
    )
    disposition: Mapped[str | None] = mapped_column(String(30))
    analyst_notes: Mapped[str | None] = mapped_column(Text)

    raw_data: Mapped[dict] = mapped_column(JSON)


from datetime import datetime, timezone
from sqlalchemy import ForeignKey, Float, DateTime


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )

    alert_id: Mapped[int] = mapped_column(
        ForeignKey("alerts.id"), index=True
    )

    provider: Mapped[str] = mapped_column(String(50))
    model: Mapped[str] = mapped_column(String(100))

    duration_seconds: Mapped[float] = mapped_column(Float)

    analysis: Mapped[dict] = mapped_column(JSON)
    evidence_snapshot: Mapped[list | None] = mapped_column(JSON(none_as_null=True))
    assessment_schema_version: Mapped[str | None] = mapped_column(String(30))
    prompt_version: Mapped[str | None] = mapped_column(String(30))
    evidence_projection_version: Mapped[str | None] = mapped_column(String(30))
    analysis_timestamp: Mapped[str | None] = mapped_column(String(32))

    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc).replace(
            tzinfo=None
        )
    )


class WazuhCheckpoint(Base):
    __tablename__ = "wazuh_checkpoints"

    source_key: Mapped[str] = mapped_column(String(80), primary_key=True)
    query_identity: Mapped[str] = mapped_column(String(64))
    revision: Mapped[int] = mapped_column(Integer, default=0)
    completed_until: Mapped[str | None] = mapped_column(String(32))
    window_start: Mapped[str | None] = mapped_column(String(32))
    window_end: Mapped[str | None] = mapped_column(String(32))
    cursor: Mapped[list | None] = mapped_column(JSON(none_as_null=True))
    pit_id: Mapped[str | None] = mapped_column(Text)
    last_success_at: Mapped[str | None] = mapped_column(String(32))
    newest_finding_at: Mapped[str | None] = mapped_column(String(32))


class CorrelationCase(Base):
    """Persistent deterministic correlation finding, kept separate from AI output."""

    __tablename__ = "correlation_cases"
    __table_args__ = (
        UniqueConstraint("case_key"),
        Index("ix_correlation_cases_scope", "origin", "source_key", "occurrence_start"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_key: Mapped[str] = mapped_column(String(80))
    rule_id: Mapped[str] = mapped_column(String(32))
    rule_version: Mapped[str] = mapped_column(String(16))
    origin: Mapped[str] = mapped_column(String(16))
    source_key: Mapped[str] = mapped_column(String(80))
    destination_host: Mapped[str] = mapped_column(String(255))
    source_ip: Mapped[str] = mapped_column(String(100))
    target_account: Mapped[str] = mapped_column(String(255))
    occurrence_start: Mapped[str] = mapped_column(String(32))
    occurrence_end: Mapped[str] = mapped_column(String(32))
    observed_failure_records: Mapped[int] = mapped_column(Integer)
    observed_success_records: Mapped[int] = mapped_column(Integer)
    supporting_alert_ids: Mapped[list] = mapped_column(JSON)
    supporting_finding_ids: Mapped[list] = mapped_column(JSON)
    coverage_status: Mapped[str] = mapped_column(String(64))
    endpoint_telemetry_completeness: Mapped[str] = mapped_column(String(64))
    explanation: Mapped[str] = mapped_column(Text)
    analyst_disposition: Mapped[str] = mapped_column(String(30), default="unreviewed")
    analyst_notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(String(32))
    updated_at: Mapped[str] = mapped_column(String(32))


class CorrelationAssessment(Base):
    """Versioned AI assessment for a synthetic correlation case."""

    __tablename__ = "correlation_assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("correlation_cases.id"), index=True)
    provider: Mapped[str] = mapped_column(String(50))
    model: Mapped[str] = mapped_column(String(100))
    duration_seconds: Mapped[float] = mapped_column(Float)
    analysis: Mapped[dict] = mapped_column(JSON)
    evidence_snapshot: Mapped[list] = mapped_column(JSON)
    assessment_schema_version: Mapped[str] = mapped_column(String(30))
    prompt_version: Mapped[str] = mapped_column(String(30))
    evidence_projection_version: Mapped[str] = mapped_column(String(30))
    analysis_timestamp: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[str] = mapped_column(String(32))
