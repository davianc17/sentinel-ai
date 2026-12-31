"""Offline tests for Milestone 7 AI-assisted correlated investigations."""

import json
import unittest
from functools import partial
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.database import get_db
from app.main import app
from app.migrations import SCHEMA_VERSION, migrate
from app.models import Alert, CorrelationAssessment, CorrelationCase
from app.services.auth_events import extract_auth_event
from app.services.auth_rules import evaluate_linux_ssh_rules
from app.services.auth_timeline import build_auth_timelines
from app.services.correlation_analyzer import analyze_correlation_case
from app.services.correlation_cases import persist_rule_matches
from test_auth_rules import make_coverage
from test_correlation_cases import seed_ssh_alerts
from test_ingestion import IsolatedDatabase


def canned_assessment(**overrides):
    return {
        "schema_version": "2",
        "risk_level": "low",
        "assessment": "inconclusive",
        "observed_facts": ["e01", "e09"],
        "inferred_conclusions": [],
        "hypotheses": [
            {"text": "May reflect repeated typing errors or authorized testing.", "evidence_ids": ["e09"]}
        ],
        "investigation_steps": ["Verify source IP ownership with the system owner."],
        "recommended_actions": ["Review surrounding SSH logs manually."],
        "uncertainties": ["Endpoint telemetry completeness is not guaranteed."],
        "insufficient_evidence": True,
        **overrides,
    }


def ollama_ok(data):
    return httpx.Response(200, json={"done": True, "response": json.dumps(data)})


class CorrelationAITests(IsolatedDatabase):
    def setUp(self):
        super().setUp()
        migrate(self.engine)

        def isolated_session():
            with Session(self.engine) as session:
                yield session

        app.dependency_overrides[get_db] = isolated_session
        self.addCleanup(app.dependency_overrides.pop, get_db)
        self.enterContext(patch("app.main.engine", self.engine))
        self.enterContext(patch("app.services.analyzer.OLLAMA_BASE_URL", "http://127.0.0.1:11434"))
        self.enterContext(patch("app.services.analyzer.AI_PROVIDER", "ollama"))
        self.enterContext(patch("app.services.analyzer.OLLAMA_MODEL", "mock-qwen3"))
        self.client = self.enterContext(TestClient(app))

        with Session(self.engine) as db:
            alerts = seed_ssh_alerts(db)
            result = evaluate_linux_ssh_rules(
                build_auth_timelines([extract_auth_event(a) for a in alerts]), make_coverage()
            )
            persist_rule_matches(db, result)
        self.case_id = self.client.get("/api/correlation-cases").json()["items"][0]["id"]

    def test_schema_v7_upgrades_to_v8_preserving_cases(self):
        with self.engine.begin() as db:
            CorrelationAssessment.__table__.drop(db)
            db.exec_driver_sql("PRAGMA user_version = 7")
        migrate(self.engine)
        migrate(self.engine)
        with self.engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("PRAGMA user_version").scalar_one(), SCHEMA_VERSION)
            self.assertEqual(SCHEMA_VERSION, 8)
            self.assertEqual(db.exec_driver_sql("SELECT count(*) FROM correlation_cases").scalar_one(), 2)

    def test_operational_case_is_blocked_before_reaching_analyzer(self):
        with Session(self.engine) as db:
            case = db.get(CorrelationCase, self.case_id)
            case.origin = "operational"
            db.commit()
        with patch("app.routers.correlations.analyze_correlation_case") as mock_analyze:
            res = self.client.post(f"/api/correlation-cases/{self.case_id}/analyze")
            self.assertEqual(res.status_code, 403)
            mock_analyze.assert_not_called()

    def test_snapshot_excludes_analyst_notes_and_preserves_history(self):
        self.client.patch(
            f"/api/correlation-cases/{self.case_id}/review",
            json={"analyst_disposition": "benign", "analyst_notes": "PRIVATE-ANALYST-NOTE-SENTINEL"},
        ).raise_for_status()

        captured = {}

        def handler(request):
            payload = json.loads(request.content)
            captured["prompt"] = payload["prompt"]
            self.assertNotIn("PRIVATE-ANALYST-NOTE-SENTINEL", payload["prompt"])
            self.assertNotIn("tools", payload)
            return ollama_ok(canned_assessment())

        analyzer = partial(analyze_correlation_case, transport=httpx.MockTransport(handler))
        with patch("app.routers.correlations.analyze_correlation_case", analyzer):
            r1 = self.client.post(f"/api/correlation-cases/{self.case_id}/analyze")
            r2 = self.client.post(f"/api/correlation-cases/{self.case_id}/analyze")

        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)
        history = self.client.get(f"/api/correlation-cases/{self.case_id}/assessments").json()
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["prompt_version"], "1")
        self.assertEqual(history[0]["assessment_schema_version"], "2")
        # Analyst review remains completely separate and untouched.
        case = self.client.get(f"/api/correlation-cases/{self.case_id}").json()
        self.assertEqual(case["analyst_disposition"], "benign")
        self.assertEqual(case["analyst_notes"], "PRIVATE-ANALYST-NOTE-SENTINEL")

    def test_invalid_reference_provider_error_and_timeout_do_not_persist(self):
        def timeout(_):
            raise httpx.ReadTimeout("mock timeout")

        cases = (
            (lambda _: ollama_ok(canned_assessment(observed_facts=["e99"])), 502),
            (lambda _: httpx.Response(503, text="secret-upstream-error"), 503),
            (timeout, 504),
        )
        for handler, expected_status in cases:
            with self.subTest(status=expected_status):
                analyzer = partial(analyze_correlation_case, transport=httpx.MockTransport(handler))
                with patch("app.routers.correlations.analyze_correlation_case", analyzer):
                    res = self.client.post(f"/api/correlation-cases/{self.case_id}/analyze")
                self.assertEqual(res.status_code, expected_status)
                self.assertNotIn("secret-upstream-error", res.text)
                self.assertEqual(
                    self.client.get(f"/api/correlation-cases/{self.case_id}/assessments").json(),
                    [],
                )


if __name__ == "__main__":
    unittest.main()
