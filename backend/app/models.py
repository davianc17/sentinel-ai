from sqlalchemy import String, Text, Integer, JSON
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True
    )

    event_id: Mapped[str] = mapped_column(
        String(255), unique=True, index=True
    )

    timestamp: Mapped[str] = mapped_column(String(100))
    agent_name: Mapped[str] = mapped_column(String(100))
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

    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=lambda: datetime.now(timezone.utc).replace(
            tzinfo=None
        )
    )
