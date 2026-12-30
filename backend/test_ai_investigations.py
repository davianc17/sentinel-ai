import json
from functools import partial
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.database import get_db
from app.main import app
from app.migrations import migrate
from app.models import Alert, Investigation
from app.schemas import AlertAnalysis
from app.services.analyzer import analyze_alert
from test_ingestion import IsolatedDatabase, fixture


def assessment(**changes):
    return {
        "schema_version": "2", "risk_level": "low", "assessment": "inconclusive",
        "observed_facts": ["e04"], "inferred_conclusions": [], "hypotheses": [],
        "investigation_steps": ["Review the authentication record."],
        "recommended_actions": [],
        "uncertainties": ["The alert alone cannot establish intent."],
        "insufficient_evidence": True,
        **changes,
    }


def ollama_response(data):
    return httpx.Response(200, json={"done": True, "response": json.dumps(data)})


class AIInvestigationTests(IsolatedDatabase):
    def setUp(self):
        super().setUp()

        def isolated_session():
            with Session(self.engine) as session:
                yield session

        self.enterContext(patch.dict(app.dependency_overrides, {get_db: isolated_session}))
        self.enterContext(patch("app.main.engine", self.engine))
        self.enterContext(patch("app.services.analyzer.OLLAMA_BASE_URL", "http://127.0.0.1:11434"))
        self.enterContext(patch("app.services.analyzer.AI_PROVIDER", "ollama"))
        self.enterContext(patch("app.services.analyzer.OLLAMA_MODEL", "mock-model"))
        self.client = self.enterContext(TestClient(app))
        document = fixture("ai-investigation")
        document["private_fixture_key"] = "sentinel-fixture-raw-only"
        imported = self.client.post("/api/alerts/import?origin=synthetic", json=[document])
        self.assertEqual(imported.json()["imported"], 1)
        self.alert_id = self.client.get("/api/alerts").json()[0]["id"]
        self.url = f"/api/alerts/{self.alert_id}"

    def analyze(self, handler):
        analyzer = partial(analyze_alert, transport=httpx.MockTransport(handler))
        with patch("app.routers.alerts.analyze_alert", analyzer):
            return self.client.post(f"{self.url}/analyze")

    def test_snapshot_matches_prompt_and_survives_alert_edit(self):
        self.client.patch(f"{self.url}/review", json={
            "disposition": "benign", "analyst_notes": "review-only sentinel",
        }).raise_for_status()

        def handler(request):
            payload = json.loads(request.content)
            snapshot = json.loads(payload["prompt"])
            self.assertEqual(request.url.host, "127.0.0.1")
            self.assertNotIn("sentinel-fixture-raw-only", payload["prompt"])
            self.assertNotIn("review-only sentinel", payload["prompt"])
            self.assertNotIn("tools", payload)
            self.snapshot = snapshot
            return ollama_response(assessment())

        response = self.analyze(handler)
        self.assertEqual(response.status_code, 200)
        saved = response.json()
        self.assertEqual(saved["evidence_snapshot"], self.snapshot)
        for key in ("analysis_timestamp", "assessment_schema_version", "prompt_version",
                    "evidence_projection_version", "duration_seconds"):
            self.assertIsNotNone(saved[key])
        self.assertEqual(saved["model"], "mock-model")
        with Session(self.engine) as db:
            db.get(Alert, self.alert_id).title = "Edited after analysis"
            db.commit()
        self.assertEqual(self.client.get(f"{self.url}/investigations").json()[0], saved)
        self.assertEqual(self.client.get(self.url).json()["disposition"], "benign")

    def test_failed_analyses_do_not_persist_or_disclose_provider_body(self):
        def timeout(_):
            raise httpx.ReadTimeout("mock deadline")

        cases = [
            (lambda _: ollama_response(assessment(observed_facts=["e99"])), 502),
            (lambda _: ollama_response(assessment(observed_facts=[{
                "text": "Fabricated source value", "evidence_ids": ["e04"],
            }])), 502),
            (lambda _: httpx.Response(200, content=b"x" * (128 * 1024 + 1)), 502),
            (lambda _: httpx.Response(503, text="private mock provider body"), 503),
            (timeout, 504),
        ]
        for handler, status in cases:
            with self.subTest(status=status):
                response = self.analyze(handler)
                self.assertEqual(response.status_code, status)
                self.assertNotIn("private mock provider body", response.text)
                self.assertEqual(self.client.get(f"{self.url}/investigations").json(), [])

    def test_legacy_investigation_reads_with_null_metadata(self):
        legacy = AlertAnalysis(
            summary="Legacy summary", risk_level="low", assessment="inconclusive",
            evidence=["Original evidence"], possible_benign_explanations=[],
            mitre_analysis="", investigation_steps=[], remediation_steps=[], uncertainties=[],
        ).model_dump()
        with Session(self.engine) as db:
            db.add(Investigation(
                alert_id=self.alert_id, provider="ollama", model="legacy",
                duration_seconds=1, analysis=legacy,
            ))
            db.commit()
        # Recreate the previous schema while retaining its actual history row.
        with self.engine.begin() as db:
            for column in ("evidence_snapshot", "assessment_schema_version", "prompt_version",
                           "evidence_projection_version", "analysis_timestamp"):
                db.exec_driver_sql(f"ALTER TABLE investigations DROP COLUMN {column}")
            db.exec_driver_sql("PRAGMA user_version = 3")
        migrate(self.engine)
        for url in (f"{self.url}/investigations", "/api/investigations"):
            saved = self.client.get(url).json()[0]
            self.assertEqual(saved["analysis"], legacy)
            self.assertIsNone(saved["evidence_snapshot"])
            self.assertIsNone(saved["assessment_schema_version"])
