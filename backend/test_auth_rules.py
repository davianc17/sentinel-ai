"""Synthetic regression tests for CORR-001 and CORR-002 Linux SSH rule evaluation."""

import unittest
from dataclasses import replace

from app.models import Alert
from app.services.auth_events import extract_auth_event
from app.services.auth_rules import OccurrenceCoverage, evaluate_linux_ssh_rules
from app.services.auth_timeline import build_auth_timelines
from app.services.normalizer import normalize_alert


def make_coverage(**overrides) -> OccurrenceCoverage:
    base = dict(
        origin="synthetic",
        source_key="linux-ssh-test",
        occurrence_start_utc="2026-12-31T10:00:00.000000000Z",
        occurrence_end_utc="2026-12-31T10:15:00.000000000Z",
        receipt_start_utc="2026-12-31T10:00:00.000000000Z",
        receipt_end_utc="2026-12-31T10:20:00.000000000Z",
        checkpoint_completed_until="2026-12-31T10:20:00.000000000Z",
        checkpoint_covered_from="2026-12-31T10:00:00.000000000Z",
        window_in_progress=False,
        lateness_horizon_seconds=300,
        lateness_horizon_validated=True,
        scan_truncated=False,
    )
    base.update(overrides)
    return OccurrenceCoverage(**base)


def ssh_record(
    alert_id: int,
    ts: str,
    *,
    action: str = "failed-password",
    outcome: str = "failure",
    user: str = "alice",
    ip: str = "192.0.2.10",
    host: str = "ub-01.example.test",
    origin: str = "synthetic",
    source_key: str = "linux-ssh-test",
    eid: str | None = None,
    pam: bool = False,
):
    event_id = eid or f"ssh-evt-{alert_id}"
    if pam:
        orig = f"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={ip} user={user}"
    elif action == "accepted-password":
        orig = f"sshd[100]: Accepted password for {user} from {ip} port 50000 ssh2"
    elif action == "failed-password":
        orig = f"sshd[100]: Failed password for {user} from {ip} port 50000 ssh2"
    else:
        orig = f"sshd[100]: Connection closed by authenticating user {user} {ip} port 50000 [preauth]"
    raw = {
        "@timestamp": ts,
        "host": {"name": host},
        "source": {"ip": ip},
        "user": {"name": user},
        "process": {"name": "pam_unix" if pam else "sshd", "pid": 100},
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
            "event": {"id": event_id},
        },
    }
    values = normalize_alert(raw)
    values["event_id"] = f"finding:{alert_id:03}"
    return extract_auth_event(Alert(id=alert_id, origin=origin, source_key=source_key, **values))


class LinuxSshRuleTests(unittest.TestCase):
    def test_corr_001_positive_and_excludes_pam_companions_and_lifecycle(self):
        records = []
        for i in range(1, 6):
            ts = f"2026-12-31T10:0{i}:00.000000100Z"
            records.append(ssh_record(i, ts, eid=f"fail-{i}"))
            records.append(ssh_record(10 + i, ts, action="pam_authenticate", pam=True, eid=f"pam-{i}"))
        # Add excluded lifecycle event.
        records.append(ssh_record(99, "2026-12-31T10:05:30Z", action="connection-reset", outcome="failure"))

        tl = build_auth_timelines(records)
        result = evaluate_linux_ssh_rules(tl, make_coverage())
        self.assertEqual(result.rule_status, "evaluated")
        self.assertEqual(result.coverage_status, "complete_ingested_findings_only")
        self.assertEqual(result.endpoint_telemetry_completeness, "unknown_not_guaranteed")
        self.assertEqual(len(result.matches), 1)
        m = result.matches[0]
        self.assertEqual(m.rule_id, "CORR-001")
        self.assertEqual(m.observed_failure_records, 5)
        self.assertEqual(m.supporting_alert_ids, (1, 2, 3, 4, 5))
        self.assertIn("Not a confirmed attack", m.explanation)

    def test_four_failures_plus_pam_companions_do_not_trigger(self):
        records = []
        for i in range(1, 5):
            ts = f"2026-12-31T10:0{i}:00.000000000Z"
            records.append(ssh_record(i, ts, eid=f"fail-{i}"))
            records.append(ssh_record(10 + i, ts, action="pam_authenticate", pam=True, eid=f"pam-{i}"))
        result = evaluate_linux_ssh_rules(build_auth_timelines(records), make_coverage())
        self.assertEqual(result.rule_status, "evaluated")
        self.assertEqual(result.matches, ())

    def test_replay_duplicate_findings_count_once(self):
        records = [
            ssh_record(1, "2026-12-31T10:01:00Z", eid="same"),
            ssh_record(2, "2026-12-31T10:01:00Z", eid="same"),
            ssh_record(3, "2026-12-31T10:01:00Z", eid="same"),
            ssh_record(4, "2026-12-31T10:01:00Z", eid="same"),
            ssh_record(5, "2026-12-31T10:01:00Z", eid="same"),
        ]
        result = evaluate_linux_ssh_rules(build_auth_timelines(records), make_coverage())
        self.assertEqual(result.matches, ())

    def test_corr_002_requires_success_strictly_after_qualifying_failures(self):
        # Success at t=0, five failures at t=1..5, NO later success -> CORR-001 only!
        records = [ssh_record(1, "2026-12-31T10:00:30Z", action="accepted-password", outcome="success")]
        for i in range(1, 6):
            records.append(ssh_record(10 + i, f"2026-12-31T10:0{i}:00Z"))
        only_fail = evaluate_linux_ssh_rules(build_auth_timelines(records), make_coverage())
        self.assertEqual([m.rule_id for m in only_fail.matches], ["CORR-001"])

        # Add success within 5 minutes AFTER the 5th failure -> CORR-001 + CORR-002!
        records.append(ssh_record(30, "2026-12-31T10:08:00Z", action="accepted-password", outcome="success"))
        both = evaluate_linux_ssh_rules(build_auth_timelines(records), make_coverage())
        self.assertEqual([m.rule_id for m in both.matches], ["CORR-001", "CORR-002"])
        self.assertEqual(both.matches[1].observed_success_records, 1)
        self.assertIn(30, both.matches[1].supporting_alert_ids)
        self.assertNotIn(1, both.matches[1].supporting_alert_ids)

    def test_rolling_window_boundary_and_out_of_order_input(self):
        # Exactly 300s apart qualifies.
        exact = [
            ssh_record(5, "2026-12-31T10:06:00.000000000Z"),
            ssh_record(2, "2026-12-31T10:02:00.000000000Z"),
            ssh_record(4, "2026-12-31T10:04:00.000000000Z"),
            ssh_record(1, "2026-12-31T10:01:00.000000000Z"),
            ssh_record(3, "2026-12-31T10:03:00.000000000Z"),
        ]
        r1 = evaluate_linux_ssh_rules(build_auth_timelines(exact), make_coverage())
        r2 = evaluate_linux_ssh_rules(build_auth_timelines(reversed(exact)), make_coverage())
        self.assertEqual(r1, r2)
        self.assertEqual([m.rule_id for m in r1.matches], ["CORR-001"])

        # 300s + 1ns apart does NOT qualify.
        too_wide = list(exact)
        too_wide[0] = ssh_record(5, "2026-12-31T10:06:00.000000001Z")
        self.assertEqual(evaluate_linux_ssh_rules(build_auth_timelines(too_wide), make_coverage()).matches, ())

    def test_account_and_source_isolation(self):
        records = [
            ssh_record(1, "2026-12-31T10:01:00Z", user="alice"),
            ssh_record(2, "2026-12-31T10:01:10Z", user="alice"),
            ssh_record(3, "2026-12-31T10:01:20Z", user="alice"),
            ssh_record(4, "2026-12-31T10:01:30Z", user="bob"),
            ssh_record(5, "2026-12-31T10:01:40Z", user="bob"),
            ssh_record(6, "2026-12-31T10:01:50Z", user="alice", source_key="other-feed"),
        ]
        result = evaluate_linux_ssh_rules(build_auth_timelines(records), make_coverage())
        self.assertEqual(result.matches, ())

    def test_abstains_on_incomplete_or_unvalidated_coverage_and_operational_origin(self):
        tl = build_auth_timelines([ssh_record(i, f"2026-12-31T10:0{i}:00Z") for i in range(1, 6)])
        cases = (
            ("unvalidated_lateness_horizon", make_coverage(lateness_horizon_validated=False)),
            ("insufficient_lateness_coverage", make_coverage(lateness_horizon_seconds=600)),
            ("missing_ingestion_checkpoint", make_coverage(checkpoint_completed_until=None)),
            ("incomplete_ingestion_checkpoint", make_coverage(checkpoint_completed_until="2026-12-31T10:19:59Z")),
            ("ingestion_window_in_progress", make_coverage(window_in_progress=True)),
            ("truncated_scan", make_coverage(scan_truncated=True)),
            ("operational_evaluation_disabled", make_coverage(origin="operational")),
        )
        for expected_reason, cov in cases:
            with self.subTest(reason=expected_reason):
                result = evaluate_linux_ssh_rules(tl, cov)
                self.assertEqual(result.rule_status, "abstained")
                self.assertEqual(result.matches, ())
                self.assertIn(expected_reason, result.abstention_reasons)

    def test_abstains_on_unresolved_or_conflicting_evidence(self):
        records = [ssh_record(i, f"2026-12-31T10:0{i}:00Z") for i in range(1, 6)]
        # Add an unresolved/conflicting entity group in the same source.
        conflict_a = ssh_record(10, "2026-12-31T10:02:00Z", eid="conflict", user="alice")
        conflict_b = ssh_record(11, "2026-12-31T10:02:00Z", eid="conflict", user="bob")
        tl = build_auth_timelines(records + [conflict_a, conflict_b])
        result = evaluate_linux_ssh_rules(tl, make_coverage())
        self.assertEqual(result.rule_status, "abstained")
        self.assertIn("unresolved_or_conflicting_evidence", result.abstention_reasons)

    def test_rejects_mechanism_none_and_checks_receipt_bounds_and_deterministic_match_id(self):
        # mechanism=None must NOT pass into password-specific rules.
        unverified = ssh_record(1, "2026-12-31T10:01:00Z")
        unverified_dict = unverified.__dict__.copy()
        unverified_dict["mechanism"] = None
        from app.services.auth_events import AuthEventRecord
        from app.services.auth_rules import _is_eligible_linux_ssh_primary
        from app.services.auth_timeline import TimelineEntry
        fake_entry = TimelineEntry(
            entry_key="evt:fake",
            event_time_utc_nanos="2026-12-31T10:01:00.000000000Z",
            outcome="failure",
            event_identity_key="evt:fake",
            supporting_alert_ids=(1,),
            supporting_finding_ids=("finding:001",),
            issues=(),
            events=(AuthEventRecord(**unverified_dict),),
            auth_role="primary_attempt",
        )
        self.assertFalse(_is_eligible_linux_ssh_primary(fake_entry))

        # Event receipt timestamp outside declared receipt bounds causes abstention.
        tl = build_auth_timelines([ssh_record(i, f"2026-12-31T10:0{i}:00Z") for i in range(1, 6)])
        outside = replace(ssh_record(100, "2026-12-31T10:05:00Z"), original_receipt_timestamp="2026-12-31T10:20:00Z")
        res = evaluate_linux_ssh_rules(build_auth_timelines([outside]), make_coverage())
        self.assertEqual(res.rule_status, "abstained")
        self.assertIn("event_outside_receipt_bounds", res.abstention_reasons)

        # Match IDs are stable across repeated runs.
        r1 = evaluate_linux_ssh_rules(tl, make_coverage())
        r2 = evaluate_linux_ssh_rules(tl, make_coverage())
        self.assertEqual(r1.matches[0].match_id, r2.matches[0].match_id)
        self.assertTrue(r1.matches[0].match_id.startswith("case:"))
        self.assertEqual(r1.matches[0].rule_version, "2")

    def test_multiple_disjoint_failure_bursts_emit_deterministic_matches(self):
        records = [ssh_record(i, f"2026-12-31T10:01:0{i}Z") for i in range(1, 6)]
        records.extend(ssh_record(10 + i, f"2026-12-31T10:10:0{i}Z") for i in range(1, 6))
        result = evaluate_linux_ssh_rules(build_auth_timelines(records), make_coverage())
        self.assertEqual([m.rule_id for m in result.matches], ["CORR-001", "CORR-001"])
        self.assertNotEqual(result.matches[0].match_id, result.matches[1].match_id)

    def test_success_uses_only_earlier_failures_even_with_an_overlapping_window(self):
        records = [ssh_record(i, f"2026-12-31T10:01:0{i}Z") for i in range(1, 6)]
        records.extend([
            ssh_record(6, "2026-12-31T10:02:00Z", action="accepted-password", outcome="success"),
            ssh_record(7, "2026-12-31T10:03:00Z"),
            ssh_record(8, "2026-12-31T10:04:00Z", action="accepted-password", outcome="success"),
        ])
        matches = evaluate_linux_ssh_rules(build_auth_timelines(records), make_coverage()).matches
        self.assertEqual([match.rule_id for match in matches], ["CORR-001", "CORR-002"])
        self.assertEqual(matches[1].supporting_alert_ids, (1, 2, 3, 4, 5, 6))
        tied = records[:4] + [records[5], ssh_record(5, "2026-12-31T10:02:00Z")]
        self.assertEqual([m.rule_id for m in evaluate_linux_ssh_rules(build_auth_timelines(tied), make_coverage()).matches], ["CORR-001"])

    def test_case_identity_survives_added_corroboration_and_burst_extension(self):
        records = [ssh_record(i, f"2026-12-31T10:01:0{i}Z", eid=f"event-{i}") for i in range(1, 6)]
        initial = evaluate_linux_ssh_rules(build_auth_timelines(records), make_coverage()).matches[0]
        later = records + [ssh_record(99, "2026-12-31T10:01:05Z", eid="event-5"), ssh_record(6, "2026-12-31T10:01:06Z")]
        updated = evaluate_linux_ssh_rules(build_auth_timelines(later), make_coverage()).matches[0]
        self.assertEqual(initial.match_id, updated.match_id)
        self.assertIn(99, updated.supporting_alert_ids)
        self.assertNotIn(6, updated.supporting_alert_ids)
        changed_followup = evaluate_linux_ssh_rules(build_auth_timelines(records), make_coverage(), followup_window_seconds=60)
        self.assertEqual(initial.match_id, changed_followup.matches[0].match_id)

    def test_coverage_lower_bound_scan_scope_and_operational_override_fail_closed(self):
        records = [ssh_record(i, f"2026-12-31T10:01:0{i}Z") for i in range(1, 6)]
        timeline = build_auth_timelines(records)
        for overrides, reason in (
            ({"checkpoint_covered_from": None}, "missing_checkpoint_start"),
            ({"checkpoint_covered_from": "2026-12-31T10:00:01Z"}, "incomplete_checkpoint_start"),
            ({"receipt_start_utc": "2026-12-31T10:00:01Z"}, "incomplete_receipt_start"),
            ({"origin": "unknown"}, "unsupported_telemetry_origin"),
        ):
            result = evaluate_linux_ssh_rules(timeline, make_coverage(**overrides))
            self.assertIn(reason, result.abstention_reasons)
            self.assertFalse(result.matches)
        scoped = replace(timeline, scan_scope=("synthetic", "different"))
        self.assertIn("coverage_scope_mismatch", evaluate_linux_ssh_rules(scoped, make_coverage()).abstention_reasons)
        result = evaluate_linux_ssh_rules(timeline, make_coverage(origin="operational"), allow_operational=True)
        self.assertFalse(result.operational_evaluation_enabled)
        self.assertIn("operational_evaluation_disabled", result.abstention_reasons)
        missing = build_auth_timelines([replace(records[0], original_receipt_timestamp=None)])
        self.assertIn("invalid_receipt_timestamp", evaluate_linux_ssh_rules(missing, make_coverage()).abstention_reasons)
        late = build_auth_timelines([replace(records[0], original_receipt_timestamp="2026-12-31T10:07:00Z")])
        self.assertIn("observed_lateness_outside_coverage", evaluate_linux_ssh_rules(late, make_coverage()).abstention_reasons)


if __name__ == "__main__":
    unittest.main()
