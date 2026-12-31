"""Isolated SQLite and HTTP tests for Milestone 4/5 correlation cases."""

import unittest
from dataclasses import replace
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.database import get_db
from app.main import app
from app.migrations import SCHEMA_VERSION, migrate
from app.models import Alert, CorrelationCase
from app.services.auth_events import extract_auth_event
from app.services.auth_rules import evaluate_linux_ssh_rules
from app.services.auth_timeline import build_auth_timelines
from app.services.correlation_cases import persist_rule_matches
from app.services.normalizer import normalize_alert
from test_auth_rules import make_coverage
from test_ingestion import IsolatedDatabase


def seed_ssh_alerts(db: Session) -> list[Alert]:
    alerts = []
    for idx in range(1, 7):
        is_success = idx == 6
        action = "accepted-password" if is_success else "failed-password"
        outcome = "success" if is_success else "failure"
        ts = f"2026-12-31T10:0{idx}:00.000000100Z"
        orig = (
            f"sshd[100]: {'Accepted' if is_success else 'Failed'} password "
            f"for alice from 192.0.2.10 port 50000 ssh2"
        )
        raw = {
            "@timestamp": ts,
            "host": {"name": "ub-01.example.test"},
            "source": {"ip": "192.0.2.10"},
            "user": {"name": "alice"},
            "process": {"name": "sshd", "pid": 100},
            "event": {
                "category": ["authentication"],
                "action": action,
                "outcome": outcome,
                "start": ts,
                "original": orig,
            },
            "wazuh": {
                "agent": {"name": "ub-01"},
                "integration": {"name": "sshd"},
                "rule": {"title": f"Synthetic SSH {action}"},
                "event": {"id": f"corr-evt-{idx}"},
            },
        }
        values = normalize_alert(raw)
        values["event_id"] = f"finding:{idx:03}"
        row = Alert(origin="synthetic", source_key="linux-ssh-test", **values)
        db.add(row)
        alerts.append(row)
    db.commit()
    for row in alerts:
        db.refresh(row)
    return alerts


class CorrelationCaseTests(IsolatedDatabase):
    def setUp(self):
        super().setUp()
        migrate(self.engine)

        def isolated_session():
            with Session(self.engine) as session:
                yield session

        app.dependency_overrides[get_db] = isolated_session
        self.addCleanup(app.dependency_overrides.pop, get_db)
        self.enterContext(patch("app.main.engine", self.engine))
        self.client = self.enterContext(TestClient(app))

    def test_schema_v6_upgrades_to_v7_preserving_existing_tables(self):
        with Session(self.engine) as db:
            alerts = seed_ssh_alerts(db)
            original_id = alerts[0].id
            alerts[0].analyst_notes = "Preserve local analyst review"
            db.commit()
        with self.engine.begin() as db:
            CorrelationCase.__table__.drop(db)
            db.exec_driver_sql("PRAGMA user_version = 6")
        migrate(self.engine)
        migrate(self.engine)
        with self.engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("PRAGMA user_version").scalar_one(), SCHEMA_VERSION)
            self.assertGreaterEqual(SCHEMA_VERSION, 7)
            self.assertEqual(db.exec_driver_sql("SELECT analyst_notes FROM alerts WHERE id=?", (original_id,)).scalar_one(),
                             "Preserve local analyst review")

    def test_incompatible_case_schema_does_not_advance_v6(self):
        with self.engine.begin() as db:
            CorrelationCase.__table__.drop(db)
            db.exec_driver_sql("CREATE TABLE correlation_cases (id INTEGER PRIMARY KEY)")
            db.exec_driver_sql("PRAGMA user_version = 6")
        with self.assertRaisesRegex(RuntimeError, "incompatible correlation case schema"):
            migrate(self.engine)
        with self.engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("PRAGMA user_version").scalar_one(), 6)

    def test_persist_is_idempotent_and_preserves_analyst_disposition(self):
        with Session(self.engine) as db:
            alerts = seed_ssh_alerts(db)
            records = [extract_auth_event(a) for a in alerts]
            result = evaluate_linux_ssh_rules(build_auth_timelines(records), make_coverage())
            self.assertEqual([m.rule_id for m in result.matches], ["CORR-001", "CORR-002"])

            first = persist_rule_matches(db, result)
            self.assertEqual((first.created, first.duplicates), (2, 0))

            # Save analyst disposition via API.
            page = self.client.get("/api/correlation-cases").json()
            self.assertEqual(len(page["items"]), 2)
            case_id = page["items"][0]["id"]
            rev = self.client.patch(
                f"/api/correlation-cases/{case_id}/review",
                json={"analyst_disposition": "benign", "analyst_notes": "Expected lab test."},
            )
            self.assertEqual(rev.status_code, 200)
            self.assertEqual(rev.json()["analyst_disposition"], "benign")

            # Re-persisting the same matches must NOT duplicate or overwrite analyst review.
            replay = persist_rule_matches(db, result)
            self.assertEqual((replay.created, replay.duplicates), (0, 2))
            stored = self.client.get(f"/api/correlation-cases/{case_id}").json()
            self.assertEqual(stored["analyst_disposition"], "benign")
            self.assertEqual(stored["analyst_notes"], "Expected lab test.")
            self.assertTrue(len(stored["supporting_evidence"]) >= 5)
            self.assertIn("not proof of attack", stored["caveat"].lower())

    def test_api_pagination_filters_and_review_error_rollback(self):
        with Session(self.engine) as db:
            alerts = seed_ssh_alerts(db)
            result = evaluate_linux_ssh_rules(
                build_auth_timelines([extract_auth_event(a) for a in alerts]), make_coverage()
            )
            persist_rule_matches(db, result)

        p1 = self.client.get("/api/correlation-cases", params={"limit": 1}).json()
        self.assertEqual(len(p1["items"]), 1)
        self.assertIsNotNone(p1["next_cursor"])
        p2 = self.client.get(
            "/api/correlation-cases", params={"limit": 1, "cursor": p1["next_cursor"]}
        ).json()
        self.assertEqual(len(p2["items"]), 1)
        self.assertIsNone(p2["next_cursor"])

        filtered = self.client.get("/api/correlation-cases", params={"rule_id": "CORR-002"}).json()
        self.assertEqual(len(filtered["items"]), 1)
        self.assertEqual(filtered["items"][0]["rule_id"], "CORR-002")

        self.assertEqual(len(self.client.get("/api/correlation-cases", params={"cursor": 9999}).json()["items"]), 2)
        self.assertEqual(self.client.get("/api/correlation-cases", params={"cursor": 2**63}).status_code, 422)
        self.assertEqual(self.client.get("/api/correlation-cases/9999").status_code, 404)

        case_id = p1["items"][0]["id"]
        self.assertEqual(
            self.client.patch(
                f"/api/correlation-cases/{case_id}/review",
                json={"analyst_disposition": "invalid_state"},
            ).status_code,
            422,
        )

        with self.engine.begin() as db:
            db.exec_driver_sql("""
                CREATE TRIGGER reject_corr_review BEFORE UPDATE ON correlation_cases
                WHEN NEW.analyst_disposition = 'confirmed'
                BEGIN SELECT RAISE(ABORT, 'forced failure'); END
            """)
        res = self.client.patch(
            f"/api/correlation-cases/{case_id}/review",
            json={"analyst_disposition": "confirmed", "analyst_notes": "secret-note"},
        )
        self.assertEqual(res.status_code, 503)
        self.assertEqual(self.client.get(f"/api/correlation-cases/{case_id}").json()["analyst_disposition"], "unreviewed")

    def test_persist_rolls_back_on_storage_failure(self):
        with Session(self.engine) as db:
            alerts = seed_ssh_alerts(db)
            result = evaluate_linux_ssh_rules(
                build_auth_timelines([extract_auth_event(a) for a in alerts]), make_coverage()
            )
            with self.engine.begin() as conn:
                conn.exec_driver_sql("""
                    CREATE TRIGGER reject_corr_insert BEFORE INSERT ON correlation_cases
                    WHEN NEW.rule_id = 'CORR-002'
                    BEGIN SELECT RAISE(ABORT, 'forced insert failure'); END
                """)
            with self.assertRaises(SQLAlchemyError):
                persist_rule_matches(db, result)
            self.assertEqual(self.client.get("/api/correlation-cases").json()["items"], [])

    def test_persistence_rejects_cross_scope_mismatches_and_operational_matches_atomically(self):
        with Session(self.engine) as db:
            alerts = seed_ssh_alerts(db)
            results = evaluate_linux_ssh_rules(build_auth_timelines([extract_auth_event(a) for a in alerts]), make_coverage())
            first, second = results.matches
            for invalid in (replace(second, origin="operational"), replace(second, source_key="unrelated"),
                            replace(second, supporting_finding_ids=("wrong",) + second.supporting_finding_ids[1:])):
                with self.assertRaises(ValueError):
                    persist_rule_matches(db, replace(results, matches=(first, invalid)))
                self.assertEqual(self.client.get("/api/correlation-cases").json()["items"], [])

    def test_detail_omits_mismatched_evidence_and_review_preserves_omitted_notes(self):
        with Session(self.engine) as db:
            alerts = seed_ssh_alerts(db)
            results = evaluate_linux_ssh_rules(build_auth_timelines([extract_auth_event(a) for a in alerts]), make_coverage())
            persist_rule_matches(db, results)
            alerts[0].source_key = "different-source"
            db.commit()
        case_id = self.client.get("/api/correlation-cases").json()["items"][0]["id"]
        url = f"/api/correlation-cases/{case_id}"
        detail = self.client.get(url).json()
        self.assertTrue(detail["supporting_evidence_incomplete"])
        self.assertNotIn(1, detail["supporting_alert_ids"])
        self.assertTrue(all(item["source_key"] == detail["source_key"] for item in detail["supporting_evidence"]))
        self.assertEqual(self.client.patch(url + "/review", json={
            "analyst_disposition": "benign", "analyst_notes": "Keep the notes",
        }).status_code, 200)
        self.assertEqual(self.client.patch(url + "/review", json={"analyst_disposition": "unreviewed"}).json()["analyst_notes"], "Keep the notes")
        result = self.client.patch(url + "/review", json={"analyst_disposition": "benign", "analyst_notes": "x" * (130 * 1024)})
        self.assertEqual(result.status_code, 413)
        self.assertEqual(self.client.patch(url + "/review", content="{}").status_code, 415)

    def test_detail_exposes_rule_name_and_separate_pam_companions_and_dashboard_stats(self):
        with Session(self.engine) as db:
            alerts = seed_ssh_alerts(db)
            # Add a PAM companion inside bob/alice window.
            pam_raw = {
                "@timestamp": "2026-12-31T10:02:00.000000100Z",
                "host": {"name": "ub-01.example.test"},
                "source": {"ip": "192.0.2.10"},
                "user": {"name": "alice"},
                "process": {"name": "pam_unix", "pid": 100},
                "event": {
                    "category": ["authentication"],
                    "action": "pam_authenticate",
                    "outcome": "failure",
                    "start": "2026-12-31T10:02:00.000000100Z",
                    "original": "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.10 user=alice",
                },
                "wazuh": {
                    "agent": {"name": "ub-01"},
                    "integration": {"name": "sshd"},
                    "rule": {"title": "Synthetic PAM companion"},
                    "event": {"id": "pam-companion-1"},
                },
            }
            vals = normalize_alert(pam_raw)
            vals["event_id"] = "finding:pam-1"
            db.add(Alert(origin="synthetic", source_key="linux-ssh-test", **vals))
            vals["event_id"] = "finding:pam-copy"
            db.add(Alert(origin="synthetic", source_key="linux-ssh-test", **vals))
            db.commit()

            result = evaluate_linux_ssh_rules(
                build_auth_timelines([extract_auth_event(a) for a in alerts]), make_coverage()
            )
            persist_rule_matches(db, result)

        dash = self.client.get("/api/dashboard").json()
        self.assertEqual(dash["correlation_cases"], 2)
        self.assertEqual(dash["unreviewed_correlation_cases"], 2)
        self.assertEqual(self.client.get("/api/wazuh-sources").json(), [])

        corr1 = self.client.get("/api/correlation-cases", params={"rule_id": "CORR-001"}).json()["items"][0]
        self.assertEqual(corr1["rule_name"], "Repeated SSH password failures")
        detail = self.client.get(f"/api/correlation-cases/{corr1['id']}").json()
        self.assertEqual(len(detail["companion_evidence"]), 1)
        self.assertEqual(detail["companion_evidence"][0]["auth_role"], "companion")
        self.assertTrue(all(ev["auth_role"] == "primary_attempt" for ev in detail["supporting_evidence"]))
        with patch("app.routers.correlations.MAX_COMPANION_CANDIDATES", 1):
            bounded = self.client.get(f"/api/correlation-cases/{corr1['id']}").json()
        self.assertTrue(bounded["companion_scan_truncated"])
        self.assertEqual(len(bounded["companion_evidence"]), 1)


if __name__ == "__main__":
    unittest.main()
