import copy
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.database import enable_foreign_keys, get_db
from app.main import app
from app.migrations import SCHEMA_VERSION, migrate
from app.schemas import AlertAnalysis, AnalysisResponse
from app.services.analyzer import validate_local_ollama_url

SAMPLES = Path(__file__).resolve().parent.parent / "samples" / "example-alerts.json"
DOCUMENT = json.loads(SAMPLES.read_text(encoding="utf-8-sig"))[0]


def fixture(event_id, timestamp="2026-12-24T15:00:00Z", level="low"):
    document = copy.deepcopy(DOCUMENT)
    source = document.get("_source", document)
    source["wazuh"]["event"] = {"id": event_id}
    source["wazuh"]["rule"]["level"] = level
    source["@timestamp"] = timestamp
    return document


def create_legacy_database(engine, *, orphan=False):
    with engine.begin() as db:
        db.exec_driver_sql("PRAGMA foreign_keys = OFF")
        db.exec_driver_sql("""
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY, event_id VARCHAR(255) NOT NULL,
                timestamp VARCHAR(100) NOT NULL, agent_name VARCHAR(100) NOT NULL,
                hostname VARCHAR(255), title VARCHAR(500) NOT NULL,
                severity VARCHAR(30) NOT NULL, rule_id VARCHAR(100),
                event_code VARCHAR(50), integration VARCHAR(100), source_ip VARCHAR(100),
                username VARCHAR(255), message TEXT, mitre_tactic VARCHAR(255),
                mitre_technique VARCHAR(255), status VARCHAR(30) NOT NULL, raw_data JSON NOT NULL
            )
        """)
        db.exec_driver_sql("CREATE UNIQUE INDEX ix_alerts_event_id ON alerts (event_id)")
        db.exec_driver_sql("""
            CREATE TABLE investigations (
                id INTEGER PRIMARY KEY, alert_id INTEGER NOT NULL REFERENCES alerts(id),
                provider VARCHAR(50) NOT NULL, model VARCHAR(100) NOT NULL,
                duration_seconds FLOAT NOT NULL, analysis JSON NOT NULL,
                created_at DATETIME NOT NULL
            )
        """)
        db.exec_driver_sql("CREATE INDEX ix_investigations_alert_id ON investigations (alert_id)")
        db.exec_driver_sql("""
            INSERT INTO alerts (
                id, event_id, timestamp, agent_name, title, severity, status, raw_data
            ) VALUES (41, 'legacy', ?, 'host', 'Existing alert', '10', 'reviewed', ?),
                     (42, 'invalid-date', 'old malformed date', 'host', 'Other alert',
                      'low', 'new', '{}')
        """, ("2026-12-24T18:00:00+03:00", '{"wazuh":{"rule":{"level":10}}}'))
        db.exec_driver_sql("""
            INSERT INTO investigations VALUES (
                82, ?, 'ollama', 'demo', 1.5, '{"summary":"stored history"}',
                '2026-12-24 15:30:00'
            )
        """, (999 if orphan else 41,))


class IsolatedDatabase(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.engine = create_engine(f"sqlite:///{Path(directory.name) / 'test.db'}")
        event.listen(self.engine, "connect", enable_foreign_keys)
        self.addCleanup(self.engine.dispose)


class MigrationTests(IsolatedDatabase):
    def test_upgrade_preserves_ids_raw_evidence_and_investigation_history(self):
        create_legacy_database(self.engine)
        migrate(self.engine)
        migrate(self.engine)
        with self.engine.connect() as db:
            row = db.exec_driver_sql("""
                SELECT event_id, timestamp, original_timestamp, severity, original_severity,
                       status, origin, source_key, raw_data, raw_document, imported_at
                FROM alerts WHERE id=41
            """).one()
            self.assertEqual(tuple(row), (
                "legacy", "2026-12-24T15:00:00.000000Z", "2026-12-24T18:00:00+03:00",
                "high", "10", "reviewed", "unknown", "manual",
                '{"wazuh":{"rule":{"level":10}}}', None, None,
            ))
            self.assertEqual(db.exec_driver_sql(
                "SELECT normalized_timestamp FROM alerts WHERE id=42"
            ).scalar_one(), "")
            self.assertEqual(tuple(db.exec_driver_sql("""
                SELECT investigations.id, alert_id, analysis
                FROM investigations JOIN alerts ON alerts.id = investigations.alert_id
            """).one()), (82, 41, '{"summary":"stored history"}'))
            self.assertEqual(db.exec_driver_sql("PRAGMA foreign_key_check").all(), [])
            self.assertEqual(db.exec_driver_sql("PRAGMA foreign_keys").scalar_one(), 1)

    def test_failed_migration_rolls_back_schema_and_data(self):
        create_legacy_database(self.engine, orphan=True)
        with self.assertRaisesRegex(RuntimeError, "foreign-key"):
            migrate(self.engine)
        with self.engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("PRAGMA user_version").scalar_one(), 0)
            self.assertEqual(db.exec_driver_sql("SELECT count(*) FROM alerts").scalar_one(), 2)
            self.assertEqual(db.exec_driver_sql("SELECT alert_id FROM investigations").scalar_one(), 999)

    def test_schema_v4_upgrades_agent_name_width_preserving_data(self):
        long_agent = "a" * 200
        with self.engine.begin() as db:
            db.exec_driver_sql("PRAGMA foreign_keys = OFF")
            db.exec_driver_sql("""
                CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY, event_id VARCHAR(255) NOT NULL,
                    timestamp VARCHAR(100) NOT NULL, normalized_timestamp VARCHAR(32) DEFAULT '',
                    original_timestamp VARCHAR(100) NOT NULL, original_severity VARCHAR(30),
                    origin VARCHAR(16) NOT NULL, source_key VARCHAR(80) NOT NULL,
                    raw_document JSON, imported_at VARCHAR(32),
                    agent_name VARCHAR(100) NOT NULL, hostname VARCHAR(255),
                    title VARCHAR(500) NOT NULL, severity VARCHAR(30) NOT NULL,
                    rule_id VARCHAR(100), event_code VARCHAR(50), integration VARCHAR(100),
                    source_ip VARCHAR(100), username VARCHAR(255), message TEXT,
                    mitre_tactic VARCHAR(255), mitre_technique VARCHAR(255),
                    status VARCHAR(30) NOT NULL, disposition VARCHAR(30), analyst_notes TEXT,
                    raw_data JSON NOT NULL,
                    UNIQUE (origin, source_key, event_id)
                )
            """)
            db.exec_driver_sql(
                "CREATE INDEX ix_alerts_timeline ON alerts (normalized_timestamp, id)"
            )
            db.exec_driver_sql(
                "CREATE INDEX ix_alerts_agent_name ON alerts (agent_name)"
            )
            db.exec_driver_sql("""
                CREATE TABLE investigations (
                    id INTEGER PRIMARY KEY, alert_id INTEGER NOT NULL REFERENCES alerts(id),
                    provider VARCHAR(50) NOT NULL, model VARCHAR(100) NOT NULL,
                    duration_seconds FLOAT NOT NULL, analysis JSON NOT NULL,
                    evidence_snapshot JSON, assessment_schema_version VARCHAR(30),
                    prompt_version VARCHAR(30), evidence_projection_version VARCHAR(30),
                    analysis_timestamp VARCHAR(32), created_at DATETIME NOT NULL
                )
            """)
            db.exec_driver_sql("""
                CREATE TABLE wazuh_checkpoints (
                    source_key VARCHAR(80) PRIMARY KEY, query_identity VARCHAR(64) NOT NULL,
                    revision INTEGER NOT NULL DEFAULT 0, completed_until VARCHAR(32),
                    window_start VARCHAR(32), window_end VARCHAR(32), cursor JSON,
                    last_success_at VARCHAR(32), newest_finding_at VARCHAR(32)
                )
            """)
            db.exec_driver_sql("""
                INSERT INTO alerts (
                    id, event_id, timestamp, normalized_timestamp, original_timestamp,
                    origin, source_key, agent_name, title, severity, status,
                    disposition, analyst_notes, raw_data
                ) VALUES (7, 'ev-v4', '2026-12-24T15:00:00.000000Z', '2026-12-24T15:00:00.000000Z',
                          '2026-12-24T15:00:00Z', 'synthetic', 'demo', ?, 'Long agent alert',
                          'low', 'reviewed', 'benign', 'Preserved note', '{}')
            """, (long_agent,))
            db.exec_driver_sql("""
                INSERT INTO investigations (
                    id, alert_id, provider, model, duration_seconds, analysis, created_at
                ) VALUES (12, 7, 'ollama', 'demo', 0.5, '{"summary":"ok"}', '2026-12-24 15:30:00')
            """)
            db.exec_driver_sql("PRAGMA user_version = 4")
        migrate(self.engine)
        migrate(self.engine)
        with self.engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("PRAGMA user_version").scalar_one(), SCHEMA_VERSION)
            columns = {row[1]: row[2] for row in db.exec_driver_sql("PRAGMA table_info(alerts)")}
            self.assertEqual(columns["agent_name"].upper(), "VARCHAR(255)")
            row = db.exec_driver_sql(
                "SELECT id, agent_name, status, disposition, analyst_notes FROM alerts WHERE id = 7"
            ).one()
            self.assertEqual(tuple(row), (7, long_agent, "reviewed", "benign", "Preserved note"))
            self.assertEqual(
                db.exec_driver_sql("SELECT alert_id FROM investigations WHERE id = 12").scalar_one(), 7
            )
            self.assertEqual(db.exec_driver_sql("PRAGMA foreign_key_check").all(), [])


class APITests(IsolatedDatabase):
    def setUp(self):
        super().setUp()

        def isolated_session():
            with Session(self.engine) as session:
                yield session

        app.dependency_overrides[get_db] = isolated_session
        self.addCleanup(app.dependency_overrides.pop, get_db)
        self.enterContext(patch("app.main.engine", self.engine))
        self.analyzer = self.enterContext(patch("app.routers.alerts.analyze_alert"))
        self.client = self.enterContext(TestClient(app))

    def submit(self, documents, **params):
        return self.client.post("/api/alerts/import", params=params, json=documents)

    def test_replay_and_source_boundaries_preserve_original_evidence(self):
        doc = {
            "_index": "example-findings",
            "_id": "export-id",
            "_source": fixture("same-id", "2026-12-24T17:00:00+02:00", 13),
        }
        self.assertEqual(self.submit([doc, doc, None]).json(), {
            "imported": 1, "duplicates": 1, "failed": 1,
            "errors": ["Document 3: invalid alert fields"],
        })
        self.assertEqual(self.submit([doc]).json()["duplicates"], 1)
        self.assertEqual(self.submit([doc], origin="operational", source_key="lab").json()["imported"], 1)
        self.assertEqual(self.submit([doc], origin="operational", source_key="other").json()["imported"], 1)
        self.assertEqual(self.submit([doc], origin="synthetic", source_key="lab").json()["imported"], 1)
        rows = self.client.get("/api/alert-page", params={"origin": "operational"}).json()["items"]
        self.assertEqual(len(rows), 2)
        detail = self.client.get(f"/api/alerts/{rows[0]['id']}").json()
        self.assertEqual(detail["original_timestamp"], "2026-12-24T17:00:00+02:00")
        self.assertEqual(detail["normalized_timestamp"], "2026-12-24T15:00:00.000000Z")
        self.assertEqual(detail["original_severity"], "13")
        self.assertEqual(detail["severity"], "critical")
        self.assertEqual(detail["event_id"], "same-id")
        self.assertEqual(detail["raw_data"], doc["_source"])
        self.assertEqual(detail["raw_document"], doc)
        self.assertTrue(detail["imported_at"])

    def test_concurrent_duplicates_have_one_winner(self):
        doc = fixture("parallel")
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.submit([doc]).json(), range(8)))
        self.assertEqual(sum(result["imported"] for result in results), 1)
        self.assertEqual(sum(result["duplicates"] for result in results), 7)

    def test_storage_failure_rolls_back_accepted_rows(self):
        with self.engine.begin() as db:
            db.exec_driver_sql("""
                CREATE TRIGGER reject_event BEFORE INSERT ON alerts
                WHEN NEW.event_id = 'reject'
                BEGIN SELECT RAISE(ABORT, 'forced test failure'); END
            """)
        self.assertEqual(self.submit([fixture("valid"), fixture("reject")]).status_code, 503)
        self.assertEqual(self.client.get("/api/alerts").json(), [])

    def test_limits_and_input_validation(self):
        url = "/api/alerts/import"
        self.assertEqual(self.submit([{}] * 501).status_code, 413)
        self.assertEqual(self.submit([DOCUMENT], origin="guessed").status_code, 422)
        self.assertEqual(self.submit([DOCUMENT], source_key="invalid space").status_code, 422)
        self.assertEqual(self.submit({}).status_code, 422)
        json_header = {"Content-Type": "application/json"}
        self.assertEqual(self.client.post(url, content=b"[1e999]", headers=json_header).status_code, 422)
        self.assertEqual(self.client.post(
            url, content=b"[{}]", headers={"Content-Type": "text/plain"}
        ).status_code, 415)
        bad_unicode = fixture("bad-unicode")
        bad_unicode["raw-only"] = "\ud800"
        response = self.client.post(
            url, content=json.dumps([bad_unicode]), headers=json_header
        )
        self.assertEqual(response.json()["failed"], 1)
        self.assertEqual(self.submit([fixture("bad-time", "2026-12-24T15:00:00")]).json()["failed"], 1)
        with patch("app.routers.alerts.MAX_IMPORT_BYTES", 8):
            self.assertEqual(self.client.post(url, content=b"[12345678]").status_code, 413)

            def chunks():
                yield b"[1234"
                yield b"5678]"

            self.assertEqual(self.client.post(url, content=chunks(), headers=json_header).status_code, 413)
            self.assertEqual(self.client.post(
                url, content=chunks(), headers={**json_header, "Content-Length": "5"}
            ).status_code, 413)
        self.assertEqual(self.client.get("/api/dashboard").json()["total_alerts"], 0)

    def test_keyset_filters_and_dashboard(self):
        self.submit([
            fixture("old", "2026-12-24T16:00:00+02:00", 5),
            fixture("tie-one", level=10),
            fixture("tie-two", level=13),
        ], origin="synthetic")
        url = "/api/alert-page"
        first = self.client.get(url, params={"limit": 1}).json()
        self.assertEqual(first["items"][0]["event_id"], "tie-two")
        self.submit([fixture("new", "2026-12-24T16:00:00Z")])
        second = self.client.get(url, params={"limit": 2, "cursor": first["next_cursor"]}).json()
        self.assertEqual([alert["event_id"] for alert in second["items"]], ["tie-one", "old"])
        self.assertIsNone(second["next_cursor"])
        filters = {"search": "TIE", "origin": "synthetic", "severity": "high",
                   "agent_name": second["items"][0]["agent_name"]}
        self.assertEqual(self.client.get(url, params=filters).json()["items"][0]["event_id"], "tie-one")
        self.assertEqual(self.client.get(url, params={"search": "%"}).json()["items"], [])
        self.assertEqual(self.client.get(url, params={"cursor": 999}).status_code, 400)
        self.assertEqual(self.client.get(url, params={"limit": 201}).status_code, 422)

        alert_id = first["items"][0]["id"]
        self.analyzer.return_value = AnalysisResponse(
            alert_id=alert_id, provider="stub", model="stub", duration_seconds=0,
            analysis=AlertAnalysis(
                summary="Synthetic response", risk_level="low", assessment="inconclusive",
                evidence=[], possible_benign_explanations=[], mitre_analysis="",
                investigation_steps=[], remediation_steps=[], uncertainties=[],
            ),
        )
        for _ in range(2):
            self.assertEqual(self.client.post(f"/api/alerts/{alert_id}/analyze").status_code, 200)
        self.assertEqual(len(self.client.get(f"/api/alerts/{alert_id}/investigations").json()), 2)
        summary = self.client.get("/api/dashboard").json()
        self.assertEqual(summary["total_alerts"], 4)
        self.assertEqual(summary["investigated_alerts"], 1)
        self.assertEqual(summary["observed_assets"], 1)
        self.assertEqual(summary["severity_counts"], {"low": 2, "high": 1, "critical": 1})
        self.assertEqual(summary["origin_counts"], {"synthetic": 3, "unknown": 1})
        self.assertEqual(summary["recent_alerts"][0]["event_id"], "new")
        self.assertEqual(self.client.get("/health").status_code, 200)

    def test_non_synthetic_telemetry_never_reaches_analyzer(self):
        doc = fixture("private")
        self.submit([doc], origin="unknown")
        self.submit([doc], origin="operational")
        for alert in self.client.get("/api/alerts").json():
            self.assertEqual(self.client.post(f"/api/alerts/{alert['id']}/analyze").status_code, 403)
        self.analyzer.assert_not_called()

    def test_analyst_review_persists_disposition_and_notes(self):
        self.submit([fixture("review-me")], origin="synthetic")
        alert_id = self.client.get("/api/alerts").json()[0]["id"]
        response = self.client.patch(
            f"/api/alerts/{alert_id}/review",
            json={"disposition": "benign", "analyst_notes": "Approved maintenance activity."},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "reviewed")
        self.assertEqual(response.json()["disposition"], "benign")
        self.assertEqual(response.json()["analyst_notes"], "Approved maintenance activity.")
        self.assertEqual(self.client.get(f"/api/alerts/{alert_id}").json()["disposition"], "benign")

    def test_analyst_review_validates_disposition_and_note_length(self):
        self.submit([fixture("review-validation")], origin="synthetic")
        alert_id = self.client.get("/api/alerts").json()[0]["id"]
        self.assertEqual(self.client.patch(
            f"/api/alerts/{alert_id}/review",
            json={"disposition": "malicious", "analyst_notes": ""},
        ).status_code, 422)
        self.assertEqual(self.client.patch(
            f"/api/alerts/{alert_id}/review",
            json={"disposition": "suspicious", "analyst_notes": "x" * 10001},
        ).status_code, 422)

    def test_analyst_review_storage_failure_rolls_back_and_logs_safely(self):
        self.submit([fixture("review-failure")], origin="synthetic")
        alert_id = self.client.get("/api/alerts").json()[0]["id"]
        with self.engine.begin() as db:
            db.exec_driver_sql("""
                CREATE TRIGGER reject_review BEFORE UPDATE ON alerts
                WHEN NEW.disposition = 'confirmed'
                BEGIN SELECT RAISE(ABORT, 'forced review failure'); END
            """)
        secret_note = "sensitive-analyst-note-sentinel"
        with self.assertLogs("app.routers.alerts", level="ERROR") as logs:
            response = self.client.patch(
                f"/api/alerts/{alert_id}/review",
                json={"disposition": "confirmed", "analyst_notes": secret_note},
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["detail"], "Unable to save analyst review")
        stored = self.client.get(f"/api/alerts/{alert_id}").json()
        self.assertEqual(stored["status"], "new")
        self.assertIsNone(stored["disposition"])
        self.assertIsNone(stored["analyst_notes"])
        joined_logs = "\n".join(logs.output)
        self.assertIn("IntegrityError", joined_logs)
        self.assertNotIn(secret_note, joined_logs)

    def test_failed_investigation_persistence_rolls_back_and_logs_safely(self):
        self.submit([fixture("inv-failure")], origin="synthetic")
        alert_id = self.client.get("/api/alerts").json()[0]["id"]
        self.analyzer.return_value = AnalysisResponse(
            alert_id=alert_id, provider="stub", model="stub", duration_seconds=0,
            analysis=AlertAnalysis(
                summary="sensitive-analysis-sentinel", risk_level="low", assessment="inconclusive",
                evidence=[], possible_benign_explanations=[], mitre_analysis="",
                investigation_steps=[], remediation_steps=[], uncertainties=[],
            ),
        )
        with self.engine.begin() as db:
            db.exec_driver_sql("""
                CREATE TRIGGER reject_investigation BEFORE INSERT ON investigations
                BEGIN SELECT RAISE(ABORT, 'forced investigation failure'); END
            """)
        with self.assertLogs("app.routers.alerts", level="ERROR") as logs:
            response = self.client.post(f"/api/alerts/{alert_id}/analyze")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json()["detail"], "Failed to save investigation")
        self.assertEqual(self.client.get(f"/api/alerts/{alert_id}/investigations").json(), [])
        joined_logs = "\n".join(logs.output)
        self.assertIn("IntegrityError", joined_logs)
        self.assertNotIn("sensitive-analysis-sentinel", joined_logs)

    def test_long_agent_name_up_to_255_is_accepted(self):
        doc = fixture("long-agent")
        doc["wazuh"]["agent"]["name"] = "host-" + ("x" * 250)
        self.assertEqual(self.submit([doc], origin="synthetic").json()["imported"], 1)
        stored = self.client.get("/api/alerts").json()[0]
        self.assertEqual(len(stored["agent_name"]), 255)

    def test_assets_summary_aggregates_platforms_and_latest_finding(self):
        empty = self.client.get("/api/assets").json()
        self.assertEqual(empty, {
            "items": [], "total_assets": 0, "total_findings": 0, "assets_with_high_risk": 0,
        })

        win_old = fixture("w1", "2026-12-24T14:00:00Z", 5)
        win_old["wazuh"]["agent"]["name"] = "ws-01"
        win_old["wazuh"]["integration"] = {"name": "windows"}
        win_old["wazuh"]["rule"]["title"] = "Old Windows finding"

        win_new = fixture("w2", "2026-12-24T16:00:00Z", 11)
        win_new["wazuh"]["agent"]["name"] = "ws-01"
        win_new["wazuh"]["integration"] = {"name": "sysmon"}
        win_new["wazuh"]["rule"]["title"] = "New Windows finding"

        linux = fixture("l1", "2026-12-24T15:00:00Z", 4)
        linux["wazuh"]["agent"]["name"] = "ub-01"
        linux["wazuh"]["integration"] = {"name": "system-auth"}
        linux["message"] = "sshd failed password"

        mixed_a = fixture("m1", "2026-12-24T15:00:00Z", 4)
        mixed_a["wazuh"]["agent"]["name"] = "mx-01"
        mixed_a["wazuh"]["integration"] = {"name": "windows-security"}

        mixed_b = fixture("m2", "2026-12-24T15:05:00Z", 14)
        mixed_b["wazuh"]["agent"]["name"] = "mx-01"
        mixed_b["wazuh"]["integration"] = {"name": "linux-audit"}

        unknown = fixture("u1", "2026-12-24T15:00:00Z", 2)
        unknown["wazuh"]["agent"]["name"] = "unk-01"
        unknown["wazuh"]["integration"] = {"name": "custom-sensor"}

        self.assertEqual(
            self.submit([win_old, win_new, linux, mixed_a, mixed_b, unknown], origin="synthetic").json()["imported"],
            6,
        )
        result = self.client.get("/api/assets").json()
        self.assertEqual(result["total_assets"], 4)
        self.assertEqual(result["total_findings"], 6)
        self.assertEqual(result["assets_with_high_risk"], 2)
        by_name = {item["name"]: item for item in result["items"]}
        self.assertEqual(by_name["ws-01"]["platform"], "Windows")
        self.assertEqual(by_name["ws-01"]["total"], 2)
        self.assertEqual(by_name["ws-01"]["high"], 1)
        self.assertEqual(by_name["ws-01"]["latest_title"], "New Windows finding")
        self.assertEqual(by_name["ub-01"]["platform"], "Linux")
        self.assertEqual(by_name["ub-01"]["high"], 0)
        self.assertEqual(by_name["mx-01"]["platform"], "Mixed evidence")
        self.assertEqual(by_name["mx-01"]["high"], 1)
        self.assertEqual(by_name["unk-01"]["platform"], "Unknown")

    def test_investigations_page_paginates_searches_and_summarizes(self):
        doc_a = fixture("inv-a")
        doc_a["wazuh"]["agent"]["name"] = "host-alpha"
        doc_a["wazuh"]["rule"]["title"] = "Alpha finding"
        doc_b = fixture("inv-b")
        doc_b["wazuh"]["agent"]["name"] = "host-beta"
        doc_b["wazuh"]["rule"]["title"] = "Beta finding"
        self.submit([doc_a, doc_b], origin="synthetic")
        alerts = {a["event_id"]: a["id"] for a in self.client.get("/api/alerts").json()}

        for event_id, risk, assessment, duration in (
            ("inv-a", "low", "likely_benign", 1.0),
            ("inv-a", "high", "suspicious", 2.0),
            ("inv-b", "critical", "likely_malicious", 3.0),
        ):
            self.analyzer.return_value = AnalysisResponse(
                alert_id=alerts[event_id], provider="stub", model="test-model",
                duration_seconds=duration,
                analysis=AlertAnalysis(
                    summary="Synthetic", risk_level=risk, assessment=assessment,
                    evidence=[], possible_benign_explanations=[], mitre_analysis="",
                    investigation_steps=[], remediation_steps=[], uncertainties=[],
                ),
            )
            self.assertEqual(self.client.post(f"/api/alerts/{alerts[event_id]}/analyze").status_code, 200)

        first = self.client.get("/api/investigations-page", params={"limit": 2}).json()
        self.assertEqual(first["total_investigations"], 3)
        self.assertEqual(first["unique_alerts"], 2)
        self.assertAlmostEqual(first["average_duration_seconds"], 2.0)
        self.assertEqual(len(first["items"]), 2)
        self.assertIsNotNone(first["next_cursor"])
        self.assertEqual(first["items"][0]["alert_title"], "Beta finding")
        self.assertEqual(first["items"][0]["risk_level"], "critical")

        second = self.client.get(
            "/api/investigations-page", params={"limit": 2, "cursor": first["next_cursor"]}
        ).json()
        self.assertEqual(len(second["items"]), 1)
        self.assertIsNone(second["next_cursor"])
        self.assertEqual(second["items"][0]["alert_title"], "Alpha finding")

        filtered = self.client.get("/api/investigations-page", params={"search": "suspicious"}).json()
        self.assertEqual(len(filtered["items"]), 1)
        self.assertEqual(filtered["items"][0]["agent_name"], "host-alpha")

        self.assertEqual(
            self.client.get("/api/investigations-page", params={"search": "%"}).json()["items"], []
        )
        self.assertEqual(
            self.client.get("/api/investigations-page", params={"cursor": 9999}).status_code, 400
        )
        self.assertEqual(
            self.client.get("/api/investigations-page", params={"limit": 201}).status_code, 422
        )
        # Legacy bulk endpoint remains intact for compatibility.
        self.assertEqual(len(self.client.get("/api/investigations").json()), 3)

    def test_load_settings_validates_log_level(self):
        from app.config import load_settings
        with patch.dict("os.environ", {"SENTINEL_LOG_LEVEL": "NOT_A_LEVEL"}, clear=False):
            self.assertEqual(load_settings(env_file=None).log_level, "INFO")
        with patch.dict("os.environ", {"SENTINEL_LOG_LEVEL": "debug"}, clear=False):
            self.assertEqual(load_settings(env_file=None).log_level, "DEBUG")

    def test_external_ollama_configuration_is_rejected(self):
        with patch("app.services.analyzer.OLLAMA_BASE_URL", "https://192.0.2.10"):
            with self.assertRaisesRegex(ValueError, "loopback"):
                validate_local_ollama_url()
            with patch("app.main.request_ollama_json") as http:
                self.assertEqual(self.client.get("/health/ai").json()["status"], "offline")
                http.assert_not_called()

    def test_docker_host_ollama_opt_in_and_ssrf_guards(self):
        from app.config import load_settings
        import socket

        with patch.dict("os.environ", {}, clear=False):
            self.assertFalse(load_settings(env_file=None).allow_docker_host_ollama)
        with patch.dict("os.environ", {"SENTINEL_ALLOW_DOCKER_HOST_OLLAMA": "yes"}, clear=False):
            self.assertFalse(load_settings(env_file=None).allow_docker_host_ollama)
        with patch.dict("os.environ", {"SENTINEL_ALLOW_DOCKER_HOST_OLLAMA": "true"}, clear=False):
            self.assertTrue(load_settings(env_file=None).allow_docker_host_ollama)

        # Rejected by default even for host.docker.internal:11434.
        with (
            patch("app.services.analyzer.ALLOW_DOCKER_HOST_OLLAMA", False),
            patch("app.services.analyzer.OLLAMA_BASE_URL", "http://host.docker.internal:11434"),
        ):
            with self.assertRaisesRegex(ValueError, "loopback"):
                validate_local_ollama_url()

        # Permitted only when opted in and resolving strictly to a private/loopback IP.
        safe_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.65.254", 11434))]
        with (
            patch("app.services.analyzer.ALLOW_DOCKER_HOST_OLLAMA", True),
            patch("app.services.analyzer.OLLAMA_BASE_URL", "http://host.docker.internal:11434"),
            patch("app.services.analyzer.socket.getaddrinfo", return_value=safe_addr),
        ):
            validate_local_ollama_url()

        # Rejected if DNS rebinds to public, TEST-NET, link-local/metadata, unspecified, or fails.
        for bad_ip in ("8.8.8.8", "198.51.100.10", "169.254.169.254", "0.0.0.0"):
            bad_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (bad_ip, 11434))]
            with (
                patch("app.services.analyzer.ALLOW_DOCKER_HOST_OLLAMA", True),
                patch("app.services.analyzer.OLLAMA_BASE_URL", "http://host.docker.internal:11434"),
                patch("app.services.analyzer.socket.getaddrinfo", return_value=bad_addr),
            ):
                with self.assertRaisesRegex(ValueError, "loopback"):
                    validate_local_ollama_url()

        with (
            patch("app.services.analyzer.ALLOW_DOCKER_HOST_OLLAMA", True),
            patch("app.services.analyzer.OLLAMA_BASE_URL", "http://host.docker.internal:11434"),
            patch("app.services.analyzer.socket.getaddrinfo", side_effect=OSError("dns failed")),
        ):
            with self.assertRaisesRegex(ValueError, "loopback"):
                validate_local_ollama_url()

        # Rejected URLs even when opt-in is enabled.
        rejected_urls = (
            "http://host.docker.internal:8080",
            "http://host.docker.internal",
            "http://evil.example.com:11434",
            "http://192.168.1.50:11434",
            "http://user@host.docker.internal:11434",
            "http://host.docker.internal:11434?x=1",
            "http://host.docker.internal:11434?",
            "http://host.docker.internal:11434#",
            "http://host.docker.internal :11434",
            "http://host.docker.internal:11434/api",
        )
        for bad_url in rejected_urls:
            with (
                patch("app.services.analyzer.ALLOW_DOCKER_HOST_OLLAMA", True),
                patch("app.services.analyzer.OLLAMA_BASE_URL", bad_url),
                patch("app.services.analyzer.socket.getaddrinfo", return_value=safe_addr),
            ):
                with self.assertRaises(ValueError):
                    validate_local_ollama_url()


if __name__ == "__main__":
    unittest.main()
