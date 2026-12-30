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
from app.migrations import migrate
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

    def test_external_ollama_configuration_is_rejected(self):
        with patch("app.services.analyzer.OLLAMA_BASE_URL", "https://192.0.2.10"):
            with self.assertRaisesRegex(ValueError, "loopback"):
                validate_local_ollama_url()
            with patch("app.main.httpx.Client") as http:
                self.assertEqual(self.client.get("/health/ai").json()["status"], "offline")
                http.assert_not_called()


if __name__ == "__main__":
    unittest.main()
