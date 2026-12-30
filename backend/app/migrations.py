"""Version the local SQLite schema without changing existing alert IDs."""
from json import loads

from sqlalchemy import inspect
from sqlalchemy.engine import Engine

from app.database import Base
from app.models import Alert, WazuhCheckpoint
from app.services.normalizer import get_nested, normalize_severity, normalize_timestamp


SCHEMA_VERSION = 4


def migrate(engine: Engine) -> None:
    with engine.connect() as connection:
        # SQLite only accepts this PRAGMA outside a transaction. Re-enable it
        # before returning the connection to the pool.
        connection.exec_driver_sql("PRAGMA foreign_keys = OFF")
        try:
            connection.exec_driver_sql("BEGIN IMMEDIATE")
            version = connection.exec_driver_sql("PRAGMA user_version").scalar_one()
            if version > SCHEMA_VERSION:
                raise RuntimeError("Database schema is newer than this application")

            if version == 0 and inspect(connection).has_table("alerts"):
                connection.exec_driver_sql("PRAGMA legacy_alter_table = ON")
                connection.exec_driver_sql("ALTER TABLE alerts RENAME TO alerts_v0")
                Alert.__table__.create(connection)
                connection.exec_driver_sql("""
                    INSERT INTO alerts (
                        id, event_id, timestamp, agent_name, hostname, title, severity,
                        rule_id, event_code, integration, source_ip, username, message,
                        mitre_tactic, mitre_technique, status, raw_data,
                        origin, source_key, original_timestamp, original_severity
                    )
                    SELECT id, event_id, timestamp, agent_name, hostname, title, severity,
                           rule_id, event_code, integration, source_ip, username, message,
                           mitre_tactic, mitre_technique, status, raw_data,
                           'unknown', 'manual', timestamp, severity
                    FROM alerts_v0
                """)
                rows = connection.exec_driver_sql(
                    "SELECT id, timestamp, severity, raw_data FROM alerts"
                )
                while batch := rows.fetchmany(500):
                    updates = []
                    for alert_id, timestamp, severity, raw_data in batch:
                        original_severity = get_nested(
                            loads(raw_data), "wazuh.rule.level", severity
                        )
                        try:
                            normalized_timestamp = normalize_timestamp(timestamp)
                        except ValueError:
                            normalized_timestamp = ""
                        updates.append((
                            normalized_timestamp or timestamp, normalized_timestamp,
                            normalize_severity(original_severity),
                            str(original_severity), alert_id,
                        ))
                    connection.exec_driver_sql("""
                        UPDATE alerts SET timestamp = ?, normalized_timestamp = ?, severity = ?,
                            original_severity = ? WHERE id = ?
                    """, updates)
                connection.exec_driver_sql("DROP TABLE alerts_v0")

            if version == 0:
                Base.metadata.create_all(connection)
                if connection.exec_driver_sql("PRAGMA foreign_key_check").first():
                    raise RuntimeError("Database contains invalid foreign-key references")
            elif version == 1:
                WazuhCheckpoint.__table__.create(connection)
                columns = {row[1] for row in connection.exec_driver_sql("PRAGMA table_info(alerts)")}
                if "disposition" not in columns:
                    connection.exec_driver_sql("ALTER TABLE alerts ADD COLUMN disposition VARCHAR(30)")
                if "analyst_notes" not in columns:
                    connection.exec_driver_sql("ALTER TABLE alerts ADD COLUMN analyst_notes TEXT")
            elif version == 2:
                columns = {row[1] for row in connection.exec_driver_sql("PRAGMA table_info(alerts)")}
                if "disposition" not in columns:
                    connection.exec_driver_sql("ALTER TABLE alerts ADD COLUMN disposition VARCHAR(30)")
                if "analyst_notes" not in columns:
                    connection.exec_driver_sql("ALTER TABLE alerts ADD COLUMN analyst_notes TEXT")
            if version < 4:
                columns = {row[1] for row in connection.exec_driver_sql("PRAGMA table_info(investigations)")}
                for column, definition in (
                    ("evidence_snapshot", "JSON"),
                    ("assessment_schema_version", "VARCHAR(30)"),
                    ("prompt_version", "VARCHAR(30)"),
                    ("evidence_projection_version", "VARCHAR(30)"),
                    ("analysis_timestamp", "VARCHAR(32)"),
                ):
                    if column not in columns:
                        connection.exec_driver_sql(
                            f"ALTER TABLE investigations ADD COLUMN {column} {definition}"
                        )

            if version < SCHEMA_VERSION:
                connection.exec_driver_sql(f"PRAGMA user_version = {SCHEMA_VERSION}")
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.exec_driver_sql("PRAGMA legacy_alter_table = OFF")
            connection.exec_driver_sql("PRAGMA foreign_keys = ON")
