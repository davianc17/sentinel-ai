"""Offline tests for Milestone 7 AI-assisted correlated investigations."""

import json
import unittest
from functools import partial
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import inspect
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.database import get_db
from app.main import app
from app.migrations import SCHEMA_VERSION, migrate
from app.models import Alert, CorrelationAssessment, CorrelationCase
from app.services.auth_events import extract_auth_event
from app.services.auth_rules import evaluate_linux_ssh_rules
from app.services.auth_timeline import build_auth_timelines
from app.services.analyzer import MAX_EVIDENCE_BYTES, MAX_RESPONSE_BYTES, request_ollama_json
from app.services.correlation_analyzer import analyze_correlation_case, project_correlation_evidence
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

    def test_schema_v8_ddl_is_rolled_back_on_failure(self):
        table = CorrelationAssessment.__table__
        with self.engine.begin() as db:
            table.drop(db)
            db.exec_driver_sql("PRAGMA user_version = 7")
        create = table.create

        def fail_after_create(connection, **kwargs):
            create(connection, **kwargs)
            raise RuntimeError("simulated migration failure")

        with patch.object(table, "create", side_effect=fail_after_create):
            with self.assertRaisesRegex(RuntimeError, "simulated migration failure"):
                migrate(self.engine)

        with self.engine.connect() as db:
            self.assertFalse(inspect(db).has_table(table.name))
            self.assertEqual(db.exec_driver_sql("PRAGMA user_version").scalar_one(), 7)
            self.assertEqual(db.exec_driver_sql("SELECT count(*) FROM correlation_cases").scalar_one(), 2)
        migrate(self.engine)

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
        self.assertEqual(history, [r2.json(), r1.json()])
        self.assertEqual(json.loads(captured["prompt"]), history[0]["evidence_snapshot"])
        path = f"/api/correlation-cases/{self.case_id}/assessments"
        self.assertEqual(self.client.get(path, params={"limit": 1}).json(), history[:1])
        self.assertEqual(self.client.get(path, params={"limit": 51}).status_code, 422)
        # Analyst review remains completely separate and untouched.
        case = self.client.get(f"/api/correlation-cases/{self.case_id}").json()
        self.assertEqual(case["analyst_disposition"], "benign")
        self.assertEqual(case["analyst_notes"], "PRIVATE-ANALYST-NOTE-SENTINEL")

    def test_invalid_reference_provider_error_and_timeout_do_not_persist(self):
        def timeout(_):
            raise httpx.ReadTimeout("mock timeout")

        cases = (
            (lambda _: ollama_ok(canned_assessment(observed_facts=["e99"])), 502),
            (lambda _: ollama_ok(canned_assessment(
                assessment="likely_malicious",
                insufficient_evidence=False,
                uncertainties=[],
                inferred_conclusions=[{"text": "Definite compromise.", "evidence_ids": ["e09"]}],
            )), 502),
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

    def test_multibyte_snapshot_retains_terminal_success_and_marks_omissions(self):
        evidence = [{
            "alert_id": index,
            "normalized_timestamp": "2026-01-01T00:00:00Z",
            "auth_role": "primary",
            "outcome": "success" if index == 12 else "failure",
            "severity": "low",
            "title": "🧪" * 500,
        } for index in range(1, 13)]
        with Session(self.engine) as db:
            case = db.get(CorrelationCase, self.case_id)
            snapshot = project_correlation_evidence(
                case, evidence, evidence[:5], supporting_incomplete=True, companion_truncated=True,
            )
        serialized = json.dumps([item.model_dump() for item in snapshot], ensure_ascii=False)
        fields = {item.field: item for item in snapshot}
        self.assertLessEqual(len(serialized.encode("utf-8")), MAX_EVIDENCE_BYTES)
        self.assertIn("outcome=success", fields["primary_record_12"].value)
        self.assertTrue(fields["primary_record_12"].truncated)
        self.assertIn("projection_warning", fields)
        self.assertIn("evidence_warning", fields)
        self.assertIn("companion_warning", fields)
        self.assertEqual(len({item.evidence_id for item in snapshot}), len(snapshot))

    def test_assessment_write_failure_leaves_no_history(self):
        handler = lambda _: ollama_ok(canned_assessment())
        analyze = partial(analyze_correlation_case, transport=httpx.MockTransport(handler))
        with (
            patch("app.routers.correlations.analyze_correlation_case", analyze),
            patch.object(Session, "commit", side_effect=OperationalError(None, None, Exception())),
        ):
            path = f"/api/correlation-cases/{self.case_id}"
            self.assertEqual(self.client.post(f"{path}/analyze").status_code, 500)
        self.assertEqual(self.client.get(f"{path}/assessments").json(), [])

    def test_health_checks_bound_invalid_responses_and_never_follow_redirects(self):
        for response, status in (
            (httpx.Response(200, json={"models": [{"name": "qwen3:8b"}]}), "ready"),
            (httpx.Response(200, json={"models": [None]}), "offline"),
            (httpx.Response(200, content=b"x" * (MAX_RESPONSE_BYTES + 1)), "offline"),
            (httpx.Response(302, headers={"Location": "http://example.test/"}), "offline"),
        ):
            def handler(request):
                self.assertEqual(request.url.path, "/api/tags")
                self.assertEqual(request.url.host, "127.0.0.1")
                return response

            fetch = partial(request_ollama_json, transport=httpx.MockTransport(handler))
            with patch("app.main.request_ollama_json", fetch), patch("app.main.OLLAMA_MODEL", "qwen3:8b"):
                self.assertEqual(self.client.get("/health/ai").json()["status"], status)


if __name__ == "__main__":
    unittest.main()
