"""Synthetic regression cases for authentication evidence and timeline scope."""

from copy import deepcopy
import unittest

from sqlalchemy.orm import Session

from app.migrations import migrate
from app.models import Alert
from app.services.auth_events import extract_auth_event
from app.services.auth_timeline import build_auth_timelines, build_auth_timelines_from_db
from app.services.normalizer import normalize_alert
from test_ingestion import IsolatedDatabase

START = "2026-12-31T10:00:00.000000100Z"
END = "2026-12-31T10:00:00.000000500Z"
RECEIVED = "2026-12-31T12:00:00.000000900Z"


def windows(code="4625", *, eid="one", time=START, host="workstation.example.test"):
    return {
        "@timestamp": RECEIVED,
        "event": {"code": code, "start": time, "id": "source-specific-id"},
        "host": {"name": host},
        "source": {"ip": "192.0.2.10"},
        "user": {"name": "SYSTEM", "target": {"name": "Alice", "domain": "DEMO"}},
        "wazuh": {
            "agent": {"name": "collector"}, "rule": {"title": "Synthetic Windows event"},
            "integration": {"name": "windows"}, "event": {"id": eid},
        },
    }


def ssh(user="Alice", *, eid="one"):
    raw = windows(eid=eid, host="linux.example.test")
    raw["wazuh"]["integration"]["name"] = "system-auth"
    raw["event"] = {"category": ["authentication"], "outcome": "failure", "start": START}
    raw["user"] = {"name": user}
    return raw


def alert(index, raw, origin="synthetic", source="correlation-test"):
    values = normalize_alert(raw)
    values["event_id"] = f"finding:{index:03}"
    return Alert(id=index, origin=origin, source_key=source, **values)


def record(index, raw, origin="synthetic", source="correlation-test"):
    return extract_auth_event(alert(index, raw, origin, source))


class AuthExtractionTests(unittest.TestCase):
    def test_classification_uses_structured_context(self):
        cases = [
            (windows(), True, "failure"), (windows("4624"), True, "success"),
            (windows("4104"), False, "unknown"), (ssh(), True, "failure"),
        ]
        unrelated = ssh()
        unrelated["event"] = {"code": "4625", "start": START}
        cases.append((unrelated, False, "unknown"))
        fim = ssh()
        fim["event"] = {"category": ["file"], "outcome": "success", "start": START}
        fim["wazuh"]["rule"]["title"] = "File contains logon failed and authentication text"
        cases.append((fim, False, "unknown"))
        for raw, is_auth, outcome in cases:
            with self.subTest(raw=raw["event"]):
                rec = record(1, raw)
                self.assertEqual((rec.is_auth_event, rec.outcome), (is_auth, outcome))

    def test_conflicting_windows_outcome_and_wrong_channel(self):
        raw = windows()
        raw["event"]["outcome"] = "success"
        self.assertIn("conflicting_outcome", record(1, raw).issues)
        raw["event"]["category"] = "authentication"
        raw["winlog"] = {"channel": "Application"}
        rec = record(1, raw)
        self.assertEqual(rec.outcome, "unknown")
        self.assertIn("conflicting_windows_context", rec.issues)

    def test_missing_and_malformed_outcomes(self):
        raw = ssh()
        del raw["event"]["outcome"]
        self.assertIn("missing_outcome", record(1, raw).issues)
        raw["event"]["outcome"] = ["success"]
        self.assertEqual(record(1, raw).outcome, "unknown")
        native = windows("4624")
        native["event"]["outcome"] = True
        self.assertEqual(record(1, native).outcome, "unknown")
        native["event"]["outcome"] = "success"
        native["event"]["action"] = "logon_failed"
        self.assertIn("conflicting_outcome", record(1, native).issues)

    def test_windows_target_domain_and_local_accounts(self):
        raw = windows()
        self.assertEqual(record(1, raw).target_account.value, "demo\\alice")
        raw["user"]["target"]["domain"] = "."
        self.assertEqual(record(1, raw).target_account.value, ".\\alice")
        raw["user"]["target"] = {"name": "Alice"}
        self.assertIsNone(record(1, raw).target_account.value)
        raw["user"]["target"] = {"name": "DEMO\\Alice", "domain": "OTHER"}
        self.assertIsNone(record(1, raw).target_account.value)
        raw["user"]["target"] = {"name": "alice@demo.example.test"}
        self.assertEqual(record(1, raw).target_account.value, "alice@demo.example.test")
        del raw["user"]["target"]
        self.assertEqual(record(1, raw).target_account.status, "missing")

    def test_no_short_host_alias_or_collector_substitution(self):
        raw = windows(host="workstation")
        self.assertEqual(record(1, raw).destination_host.status, "ambiguous")
        raw["host"]["hostname"] = "workstation.example.test"
        self.assertEqual(record(1, raw).destination_host.status, "conflicting")
        raw["host"].pop("hostname")
        raw["host"]["id"] = "synthetic-device"
        self.assertEqual(record(1, raw).destination_host.value, "host-id:synthetic-device")
        del raw["host"]
        self.assertIsNone(record(1, raw).destination_host.value)

    def test_invalid_multivalued_scoped_and_conflicting_ips(self):
        for value in (["192.0.2.10"], 3221225994, "fe80::1%eth0", "0.0.0.0"):
            with self.subTest(value=value):
                raw = ssh()
                raw["source"]["ip"] = value
                self.assertEqual(record(1, raw).source_ip.status, "ambiguous")
        raw = ssh()
        raw["client"] = {"ip": "192.0.2.20"}
        self.assertEqual(record(1, raw).source_ip.status, "conflicting")
        raw["client"]["ip"] = "::ffff:192.0.2.10"
        self.assertEqual(record(1, raw).source_ip.value, "192.0.2.10")

    def test_received_time_cannot_substitute_for_occurrence(self):
        raw = windows(time=None)
        self.assertIsNone(record(1, raw).event_time_utc_nanos)
        raw["winlog"] = {"time_created": "2026-12-31T11:00:00.000000100+01:00"}
        self.assertEqual(record(1, raw).event_time_utc_nanos, START)
        raw["event"]["start"] = END
        self.assertIn("conflicting_event_timestamps", record(1, raw).issues)
        raw["event"]["start"] = "invalid"
        self.assertIsNone(record(1, raw).event_time_utc_nanos)

    def test_native_record_id_requires_host_channel_and_time_and_handles_reuse(self):
        raw = windows(eid=None)
        raw["winlog"] = {"record_id": 42}
        self.assertIsNone(record(1, raw).event_identity_key)
        raw["winlog"]["channel"] = "Security"
        key = record(1, raw).event_identity_key
        self.assertIsNotNone(key)
        raw["winlog"]["record_id"] = "00042"
        self.assertEqual(record(2, raw).event_identity_key, key)
        for sibling in ("channel", "time", "host"):
            other = deepcopy(raw)
            if sibling == "channel":
                other["winlog"]["channel"] = "OtherChannel"
            elif sibling == "time":
                other["event"]["start"] = END
            else:
                other["host"]["name"] = "other.example.test"
            self.assertNotEqual(record(2, other).event_identity_key, key, sibling)

    def test_event_document_identity_requires_index_and_ignores_finding_id(self):
        raw = ssh(eid=None)
        raw["event"].update({"id": "provider-local-id", "doc_id": "event-doc"})
        self.assertIsNone(record(1, raw).event_identity_key)
        raw["event"]["index"] = "events-a"
        key = record(1, raw).event_identity_key
        self.assertIsNotNone(key)
        self.assertEqual(record(2, raw).event_identity_key, key)
        raw["event"]["index"] = "events-b"
        self.assertNotEqual(record(3, raw).event_identity_key, key)


class AuthTimelineTests(IsolatedDatabase):
    def setUp(self):
        super().setUp()
        migrate(self.engine)

    def test_same_log_different_findings_and_different_logs_are_not_attempts(self):
        raw = windows()
        first = record(1, raw)
        second = record(2, raw)
        third_raw = windows("4768", eid="two")
        third_raw["event"].update({"category": ["authentication"], "outcome": "failure"})
        third = record(3, third_raw)
        self.assertNotEqual(first.event_identity_key, third.event_identity_key)
        result = build_auth_timelines([third, second, first])
        entries = result.timelines[0].entries
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].supporting_alert_ids, (1, 2))
        self.assertEqual(entries[0].supporting_finding_ids, ("finding:001", "finding:002"))
        self.assertEqual(entries[0].events, (first, second))
        self.assertFalse(any(entry.countable_for_threshold for entry in entries))

    def test_shared_event_with_conflicting_entities_is_quarantined(self):
        raw = windows()
        other = deepcopy(raw)
        other["user"]["target"]["domain"] = "OTHER"
        result = build_auth_timelines([record(1, raw), record(2, other)])
        self.assertEqual(result.timelines, ())
        self.assertEqual(result.excluded_groups[0].reason, "conflicting_entities")
        self.assertEqual(len(result.excluded_groups[0].events), 2)

    def test_shared_event_outcome_conflict_preserves_evidence(self):
        result = build_auth_timelines([record(1, windows()), record(2, windows("4624"))])
        entry = result.timelines[0].entries[0]
        self.assertEqual(entry.outcome, "unknown")
        self.assertIn("classification_conflict_across_findings", entry.issues)

    def test_non_auth_sibling_of_known_event_does_not_silently_validate_it(self):
        result = build_auth_timelines([record(1, windows()), record(2, windows("4104"))])
        self.assertEqual(result.excluded_non_auth, 1)
        entry = result.timelines[0].entries[0]
        self.assertEqual(entry.outcome, "unknown")
        self.assertEqual(entry.supporting_alert_ids, (1, 2))

    def test_entities_and_feeds_are_isolated(self):
        other_ip = ssh(eid="other-client")
        other_ip["source"]["ip"] = "192.0.2.20"
        other_host = ssh(eid="other-host")
        other_host["host"]["name"] = "linux.other.test"
        other_domain = windows(eid="another-domain")
        other_domain["user"]["target"]["domain"] = "OTHER"
        records = [record(1, ssh()), record(2, ssh(), "operational"),
                   record(3, ssh(), source="another"), record(4, ssh("alice", eid="different-case")),
                   record(5, other_host), record(6, other_ip),
                   record(7, windows(eid="different-platform")), record(8, other_domain)]
        self.assertEqual(len(build_auth_timelines(records).timelines), 8)
        self.assertEqual(build_auth_timelines(records), build_auth_timelines(reversed(records)))

    def test_scope_budget_and_exact_window_use_occurrence_not_receipt(self):
        with Session(self.engine) as db:
            rows = [windows(eid="before", time="2026-12-31T10:00:00.000000099Z"),
                    windows(eid="inclusive", time=START),
                    windows(eid="before-end", time="2026-12-31T10:00:00.000000499Z"),
                    windows(eid="exclusive", time=END), windows(eid="no-time", time=None)]
            db.add_all(alert(i, raw) for i, raw in enumerate(rows, 1))
            db.add(alert(6, windows(), "operational"))
            db.add(alert(7, windows(), source="different-feed"))
            db.commit()
            db.add(alert(8, windows(eid="pending")))
            kwargs = dict(origin="synthetic", source_key="correlation-test", start_utc=START, end_utc=END)
            result = build_auth_timelines_from_db(db, **kwargs, max_alerts=5)
            self.assertFalse(result.truncated)
            self.assertEqual(result.alerts_scanned, 5)
            self.assertEqual([entry.supporting_alert_ids for entry in result.timelines[0].entries], [(2,), (3,)])
            self.assertEqual(result.excluded_groups[0].reason, "missing_or_invalid_occurrence_time")
            result = build_auth_timelines_from_db(db, **kwargs, max_alerts=2)
            self.assertTrue(result.truncated)
            self.assertEqual(result.alerts_scanned, 2)
            self.assertEqual(len(db.new), 1)
            for limit in (0, 5001, True, 1.5):
                with self.assertRaises(ValueError):
                    build_auth_timelines_from_db(db, **kwargs, max_alerts=limit)

    def test_conflicting_occurrence_outside_window_is_not_ignored(self):
        records = [record(1, windows()), record(2, windows(time=END))]
        result = build_auth_timelines(records, window=(START, END))
        self.assertFalse(result.timelines)
        self.assertEqual(result.excluded_groups[0].reason, "conflicting_occurrence_times")
