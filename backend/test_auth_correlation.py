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
        raw["winlog"] = {"record_id": 42, "time_created": START}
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
                other["winlog"]["time_created"] = END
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


class LabObservationClassificationTests(unittest.TestCase):
    def native(self, code="4624", ts=START, **data):
        raw = windows(code, time=ts, **data)
        raw["winlog"] = {
            "record_id": 22, "channel": "Security", "time_created": ts,
            "event_data": {"LogonType": "10"},
        }
        return raw

    def test_windows_xml_parser_extracts_fields_and_blocks_unsafe_xml(self):
        from app.services.windows_xml import MAX_WINDOWS_XML_BYTES, parse_windows_event_xml

        sample_xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="Microsoft-Windows-Security-Auditing"/>
            <EventID>4625</EventID>
            <TimeCreated SystemTime="2026-12-31T10:00:01.1234567Z"/>
            <EventRecordID>55001</EventRecordID>
            <Correlation ActivityID="{11111111-1111-1111-1111-111111111111}"/>
            <Channel>Security</Channel>
            <Computer>ws-01.demo.example.test</Computer>
          </System>
          <EventData>
            <Data Name="LogonType">3</Data>
            <Data Name="TargetUserName">alice</Data>
            <Data Name="TargetDomainName">DEMO</Data>
            <Data Name="IpAddress">192.0.2.44</Data>
          </EventData>
        </Event>"""
        ok = parse_windows_event_xml(sample_xml)
        self.assertIsNone(ok.error)
        self.assertIsNotNone(ok.parsed)
        self.assertEqual(ok.parsed.event_record_id, "55001")
        self.assertEqual(ok.parsed.event_data["LogonType"], "3")
        self.assertEqual(ok.parsed.activity_id, "{11111111-1111-1111-1111-111111111111}")

        xxe = "<!DOCTYPE foo [<!ENTITY xxe 'bad'>]><Event/>"
        self.assertEqual(parse_windows_event_xml(xxe).error, "unsafe_event_original_xml")
        oversized = "<Event>" + ("a" * MAX_WINDOWS_XML_BYTES) + "</Event>"
        self.assertEqual(parse_windows_event_xml(oversized).error, "oversized_event_original_xml")
        self.assertEqual(parse_windows_event_xml("<Event><broken>").error, "invalid_event_original_xml")
        self.assertEqual(parse_windows_event_xml("<Other/>").error, "unexpected_event_original_root")

    def test_windows_4624_type10_primary_vs_type3_contextual(self):
        rdp = self.native(eid="rdp-1")
        rec_rdp = record(1, rdp)
        self.assertEqual(rec_rdp.auth_role, "primary_attempt")
        self.assertEqual(rec_rdp.mechanism, "windows_rdp_logon_type_10")

        net = windows("4624", eid="net-1")
        net["winlog"] = {"event_data": {"LogonType": "3"}}
        rec_net = record(2, net)
        self.assertEqual(rec_net.auth_role, "contextual")
        self.assertEqual(rec_net.mechanism, "windows_network_logon_type_3")

        tl = build_auth_timelines([rec_rdp, rec_net]).timelines[0]
        self.assertEqual(tl.primary_success_record_count, 1)
        self.assertEqual(tl.contextual_count, 1)

    def test_windows_4625_type3_does_not_infer_rdp_and_counts_7_records_sharing_activity_id(self):
        shared_activity = "{22222222-2222-2222-2222-222222222222}"
        records = []
        for i in range(1, 8):
            ts = f"2026-12-31T10:00:0{i}.000000100Z"
            xml = (
                '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
                "<System>"
                '<Provider Name="Microsoft-Windows-Security-Auditing"/>'
                "<EventID>4625</EventID>"
                f'<TimeCreated SystemTime="{ts}"/>'
                f"<EventRecordID>{70000 + i}</EventRecordID>"
                f'<Correlation ActivityID="{shared_activity}"/>'
                "<Channel>Security</Channel>"
                "<Computer>ws-01.demo.example.test</Computer>"
                "</System>"
                "<EventData>"
                '<Data Name="LogonType">3</Data>'
                '<Data Name="TargetUserName">alice</Data>'
                '<Data Name="TargetDomainName">DEMO</Data>'
                '<Data Name="IpAddress">192.0.2.10</Data>'
                "</EventData>"
                "</Event>"
            )
            raw = {
                "@timestamp": RECEIVED,
                "event": {"original": xml},
                "wazuh": {
                    "agent": {"name": "collector"},
                    "rule": {"title": "Synthetic 4625"},
                    "integration": {"name": "windows"},
                },
            }
            rec = record(i, raw)
            self.assertEqual(rec.auth_role, "primary_attempt")
            self.assertEqual(rec.logon_type, "3")
            self.assertEqual(rec.mechanism, "windows_network_failure_type_3")
            self.assertNotIn("rdp", rec.mechanism)
            self.assertEqual(rec.activity_id, shared_activity)
            self.assertEqual(rec.event_identity_basis, "windows_record")
            records.append(rec)

        tl = build_auth_timelines(records).timelines[0]
        # Six reported password submissions produced seven distinct records.
        self.assertEqual(tl.primary_failure_record_count, 7)
        self.assertFalse(any(e.countable_for_threshold for e in tl.entries))

    def test_upn_and_netbios_stay_separate_without_verified_account_alias(self):
        upn_raw = windows(eid="upn-1")
        upn_raw["user"]["target"] = {"name": "alice@demo.example.test"}
        netbios_raw = windows(eid="nb-1")
        netbios_raw["user"]["target"] = {"name": "DEMO\\alice"}

        # Without verified mapping, representations stay separate.
        unmapped_tl = build_auth_timelines([record(1, upn_raw), record(2, netbios_raw)])
        self.assertEqual(len(unmapped_tl.timelines), 2)

        upn_raw["winlog"] = {"event_data": {"TargetUserName": "DEMO\\alice"}}
        self.assertEqual(record(1, upn_raw).target_account.status, "conflicting")

    def test_linux_success_five_failures_with_pam_companions_then_success(self):
        def ssh_event(idx, ts, action, outcome, *, pam=False):
            raw = ssh(user="alice", eid=f"lin-{idx}")
            raw["event"] = {
                "category": ["authentication"],
                "action": action,
                "outcome": outcome,
                "start": ts,
            }
            raw["process"] = {"name": "pam_unix" if pam else "sshd"}
            if pam:
                raw["event"]["original"] = "sshd[42]: pam_unix(sshd:auth): authentication failure; uid=0 euid=0 rhost=192.0.2.10 user=alice"
            else:
                verb = "Accepted" if outcome == "success" else "Failed"
                raw["event"]["original"] = f"sshd[42]: {verb} password for alice from 192.0.2.10 port 50000 ssh2"
            return record(idx, raw)

        events = [
            ssh_event(1, "2026-12-31T10:00:00.000000000Z", "accepted-password", "success"),
        ]
        for n in range(1, 6):
            ts_fail = f"2026-12-31T10:00:{n:02d}.000000100Z"
            ts_pam = f"2026-12-31T10:00:{n:02d}.000000050Z"
            events.append(ssh_event(10 + n, ts_fail, "failed-password", "failure"))
            events.append(ssh_event(20 + n, ts_pam, "pam_authenticate", "failure", pam=True))
        events.append(
            ssh_event(30, "2026-12-31T10:00:10.000000000Z", "accepted-password", "success")
        )

        tl = build_auth_timelines(events).timelines[0]
        self.assertEqual(tl.primary_failure_record_count, 5)
        self.assertEqual(tl.companion_count, 5)
        self.assertEqual(tl.primary_success_record_count, 2)
        self.assertFalse(any(entry.countable_for_threshold for entry in tl.entries))

        # Verify ordering: initial success at t=0 cannot satisfy failure-followed-by-success.
        primary = [e for e in tl.entries if e.auth_role == "primary_attempt"]
        self.assertEqual(primary[0].outcome, "success")
        self.assertEqual([e.outcome for e in primary[1:6]], ["failure"] * 5)
        self.assertEqual(primary[6].outcome, "success")
        # Confirm no success before the 5th failure counts as a post-failure success.
        fifth_failure_time = primary[5].event_time_utc_nanos
        prior_successes = [e for e in primary if e.outcome == "success" and e.event_time_utc_nanos <= fifth_failure_time]
        after_successes = [e for e in primary if e.outcome == "success" and e.event_time_utc_nanos > fifth_failure_time]
        self.assertEqual(len(prior_successes), 1)
        self.assertEqual(len(after_successes), 1)
        self.assertEqual(after_successes[0].supporting_alert_ids, (30,))

    def test_pam_user_id_never_substitutes_for_target_account(self):
        raw = ssh(user=None, eid="pam-uid-0")
        raw["event"].update({"action": "pam_authenticate", "outcome": "failure", "original":
                             "sshd[42]: pam_unix(sshd:auth): authentication failure; uid=0 euid=0 ruser=root rhost=192.0.2.10"})
        raw["process"] = {"name": "pam_unix"}
        raw["user"] = {"id": "0", "name": "root", "target": {"name": "root"}}
        rec = record(1, raw)
        self.assertEqual(rec.auth_role, "companion")
        self.assertEqual(rec.target_account.status, "missing")
        self.assertIsNone(rec.target_account.value)

    def test_excludes_logout_sudo_session_open_and_connection_reset(self):
        for action in ("logout", "logoff", "sudo", "session-open", "session-opened", "connection-reset"):
            with self.subTest(action=action):
                raw = ssh(eid=f"excl-{action}")
                raw["event"]["action"] = action
                rec = record(1, raw)
                self.assertFalse(rec.is_auth_event)
                self.assertEqual(rec.auth_role, "excluded")
                self.assertEqual(rec.outcome, "unknown")

        logoff = windows("4634", eid="win-logoff")
        rec_logoff = record(2, logoff)
        self.assertFalse(rec_logoff.is_auth_event)
        self.assertEqual(rec_logoff.auth_role, "excluded")

    def test_xml_rejects_foreign_namespaces_duplicates_and_resource_edges(self):
        from app.services.windows_xml import MAX_VALUE_CHARS, MAX_WINDOWS_XML_BYTES, parse_windows_event_xml

        ns = "http://schemas.microsoft.com/win/2004/08/events/event"
        self.assertEqual(parse_windows_event_xml(
            f'<w:Event xmlns:w="{ns}"><w:System><w:EventID>4625</w:EventID></w:System></w:Event>'
        ).parsed.event_id, "4625")
        malformed = [
            '<Event xmlns="urn:other"><System/></Event>',
            f'<Event xmlns="{ns}"><System xmlns=""><EventID>4625</EventID></System></Event>',
            '<Event><System xmlns="urn:other"/><System/></Event>',
            "<Event><System/><System/></Event>",
            "<Event><System><EventID>4625</EventID><EventID>4624</EventID></System></Event>",
            '<Event><System/><EventData><Data Name="TargetUserName"/><Data Name="targetusername">a</Data></EventData></Event>',
            "<Event><System><EventID>4625<Extra/>4624</EventID></System></Event>",
            f"<Event><System><Computer>{'x' * (MAX_VALUE_CHARS + 1)}</Computer></System></Event>",
            "<Event><System/>" + "<N>" * 17 + "</N>" * 17 + "</Event>",
            "<Event><System/><RenderingInfo>" + "<N/>" * 256 + "</RenderingInfo></Event>",
            " " * (MAX_WINDOWS_XML_BYTES + 1),
            "é" * (MAX_WINDOWS_XML_BYTES // 2 + 1),
            "\ud800",
            "<?xml version='1.0' encoding='unknown'?><Event><System/></Event>",
            '<!DOCTYPE Event SYSTEM "https://example.test/event.dtd"><Event><System/></Event>',
        ]
        for index, payload in enumerate(malformed):
            with self.subTest(case=index):
                result = parse_windows_event_xml(payload)
                self.assertIsNotNone(result.error)
                self.assertIsNone(result.parsed)

    def test_native_time_reconciles_millisecond_truncation_only_and_filters_exactly(self):
        native = "2026-12-31T10:00:00.123456700Z"
        raw = self.native(ts=native)
        del raw["winlog"]["time_created"]
        raw["event"]["original"] = f'<Event><System><TimeCreated SystemTime="{native}"/></System></Event>'
        raw["event"]["start"] = "2026-12-31T11:00:00.123+01:00"
        parsed = record(1, raw)
        self.assertEqual(parsed.event_time_utc_nanos, native)
        self.assertEqual(parsed.event_time_source, "event.original:SystemTime")
        coarse = windows("4624", time="2026-12-31T10:00:00.123Z")
        grouped = build_auth_timelines([parsed, record(2, coarse)], window=(
            "2026-12-31T10:00:00.123400000Z", "2026-12-31T10:00:00.123500000Z",
        ))
        self.assertEqual(grouped.timelines[0].entries[0].supporting_alert_ids, (1, 2))
        self.assertEqual(grouped.timelines[0].entries[0].event_time_utc_nanos, native)
        for conflicting in ("2026-12-31T10:00:00.124Z", "2026-12-31T10:00:00.123000001Z"):
            raw["event"]["start"] = conflicting
            rec = record(1, raw)
            self.assertIsNone(rec.event_time_utc_nanos)
            self.assertIn("conflicting_event_timestamps", rec.issues)

    def test_native_aliases_deduplicate_copies_and_quarantine_conflicting_native_keys(self):
        raw = self.native()
        copy = deepcopy(raw)
        copy["wazuh"]["event"]["id"] = "a-second-received-log"
        entries = build_auth_timelines([record(2, copy), record(1, raw)]).timelines[0].entries
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].supporting_alert_ids, (1, 2))
        self.assertEqual(entries[0].auth_role, "primary_attempt")
        copy["wazuh"]["event"]["id"] = "one"
        copy["winlog"]["record_id"] += 1
        result = build_auth_timelines([record(1, raw), record(2, copy)])
        self.assertEqual(result.timelines, ())
        self.assertEqual(result.excluded_groups[0].reason, "conflicting_event_identity")

    def test_xml_conflicts_and_malformed_xml_do_not_promote_normalized_event(self):
        raw = self.native()
        raw["event"]["original"] = "<Event><System><EventID>4625</EventID></System></Event>"
        conflict = record(1, raw)
        self.assertEqual(conflict.outcome, "unknown")
        self.assertIn("conflicting_windows_event_code", conflict.issues)
        raw["event"]["original"] = "<Event><System>"
        self.assertEqual(record(2, raw).auth_role, "ambiguous")
        raw["event"]["original"] = '<Event><System/><EventData><Data Name="LogonType">3</Data></EventData></Event>'
        self.assertIn("logon_type_conflicting", record(3, raw).issues)
        raw["event"]["original"] = '<Event><System><EventRecordID>23</EventRecordID></System></Event>'
        self.assertEqual(record(4, raw).event_identity_status, "conflicting")

    def test_sids_split_reused_names_and_do_not_resolve_unqualified_accounts(self):
        a = self.native(eid="a")
        b = self.native(eid="b")
        b["winlog"]["record_id"] = 23
        a["user"]["target"]["id"] = "S-1-5-21-100-200-300-1001"
        b["user"]["target"]["id"] = "S-1-5-21-100-200-300-1002"
        self.assertEqual(len(build_auth_timelines([record(1, a), record(2, b)]).timelines), 2)
        a["winlog"]["event_data"]["TargetUserSid"] = b["user"]["target"]["id"]
        self.assertIn("target_sid_conflicting", record(1, a).issues)
        del b["user"]["target"]["domain"]
        self.assertIsNone(record(2, b).target_account.value)

    def test_linux_original_structure_pid_and_outcome_cross_checks(self):
        line = "Jan  2 01:02:03 linux.example.test sshd[42]: Failed password for invalid user Alice from 192.0.2.10 port 50000 ssh2 [preauth]"
        raw = ssh()
        raw["event"].update({"action": "failed-password", "original": line})
        raw["process"] = {"name": "sshd", "pid": 42}
        rec = record(1, raw)
        self.assertEqual((rec.auth_role, rec.target_account.value, rec.process_pid, rec.client_port), ("primary_attempt", "Alice", "42", 50000))
        for path, value, issue in (
            ("process", {"name": "sshd", "pid": 41}, "conflicting_linux_pid"),
            ("process", {"name": "cron", "pid": 42}, "conflicting_linux_process"),
            ("source", {"ip": "192.0.2.55"}, "source_ip_conflicting"),
            ("user", {"name": "alice"}, "target_account_conflicting"),
        ):
            corrupted = deepcopy(raw)
            corrupted[path] = value
            rec = record(2, corrupted)
            self.assertEqual(rec.auth_role, "ambiguous")
            self.assertIn(issue, rec.issues)
        raw["event"]["outcome"] = "success"
        self.assertIn("conflicting_outcome", record(3, raw).issues)
        for text in (None, "audit note: Failed password for Alice from 192.0.2.10 port 50000 ssh2",
                     "sshd[42]: Failed publickey for Alice from 192.0.2.10 port 50000 ssh2"):
            raw["event"]["original"] = text
            self.assertNotEqual(record(4, raw).auth_role, "primary_attempt")

    def test_original_lifecycle_and_pam_duplicate_keys_override_optimistic_metadata(self):
        raw = ssh()
        raw["event"]["action"] = "failed-password"
        for message in ("sshd[42]: Connection closed by authenticating user Alice 192.0.2.10 port 50000 [preauth]",
                        "sshd[42]: pam_unix(sshd:session): session opened for user Alice(uid=1000)",
                        "pam_unix(sudo:auth): authentication failure; uid=0 user=Alice"):
            raw["event"]["original"] = message
            self.assertEqual(record(1, raw).auth_role, "excluded")
        raw["event"]["original"] = "sshd[42]: pam_unix(sshd:auth): authentication failure; user=Alice user=other"
        self.assertIn("invalid_pam_fields", record(2, raw).issues)


class IdentityBlockerRegressionTests(unittest.TestCase):
    def direct_linux(self):
        raw = ssh(user="alice", eid="linux-route")
        raw["host"] = {"hostname": "endpoint"}
        raw["wazuh"]["agent"] = {"id": "003", "name": "endpoint", "host": {"hostname": "endpoint"}}
        raw["wazuh"]["protocol"] = {"location": "journald", "queue": 49}
        raw["event"]["original"] = "Jan  2 01:02:03 endpoint sshd[42]: Failed password for alice from 192.0.2.10 port 50000 ssh2"
        return raw

    def test_linux_device_mapping_resolves_verified_direct_event_and_isolates_sources(self):
        from app.services.auth_events import DeviceIdentityMapping

        mapping = DeviceIdentityMapping(
            origin="synthetic",
            source_key="wazuh-lab",
            agent_id="003",
            agent_name="endpoint",
            expected_host="endpoint",
            canonical_host_id="verified-endpoint",
            collection_location="journald",
            collection_queue="49",
            direct_collection=True,
        )
        raw = self.direct_linux()

        # Without mapping, short hostname stays ambiguous.
        self.assertEqual(record(1, raw, source="wazuh-lab").destination_host.status, "ambiguous")

        # Matching origin, source, agent_id, agent_name, and host resolves.
        resolved = extract_auth_event(alert(1, raw, source="wazuh-lab"), device_mappings=[mapping])
        self.assertEqual(resolved.destination_host.status, "resolved")
        self.assertEqual(resolved.destination_host.value, "mapped-device:verified-endpoint")
        self.assertEqual(resolved.auth_role, "primary_attempt")

        # Cross-source and cross-origin isolation.
        self.assertEqual(
            extract_auth_event(alert(2, raw, origin="operational", source="wazuh-lab"), device_mappings=[mapping]).destination_host.status,
            "ambiguous",
        )
        self.assertEqual(
            extract_auth_event(alert(3, raw, origin="synthetic", source="other-feed"), device_mappings=[mapping]).destination_host.status,
            "ambiguous",
        )

    def test_linux_device_mapping_rejects_forwarded_and_conflicting_mappings(self):
        from app.services.auth_events import DeviceIdentityMapping

        base_mapping = DeviceIdentityMapping(
            origin="synthetic",
            source_key="wazuh-lab",
            agent_id="003",
            agent_name="endpoint",
            expected_host="endpoint",
            canonical_host_id="verified-endpoint",
            collection_location="journald",
            collection_queue="49",
            direct_collection=True,
        )
        raw = self.direct_linux()

        # Forwarded via differing observer.hostname.
        fwd_obs = deepcopy(raw)
        fwd_obs["observer"] = {"hostname": "syslog-relay.example.test"}
        self.assertEqual(
            extract_auth_event(alert(1, fwd_obs, source="wazuh-lab"), device_mappings=[base_mapping]).destination_host.status,
            "ambiguous",
        )

        # Forwarded via log.source.address.
        fwd_addr = deepcopy(raw)
        fwd_addr["log"] = {"source": {"address": "192.0.2.250"}}
        self.assertEqual(
            extract_auth_event(alert(2, fwd_addr, source="wazuh-lab"), device_mappings=[base_mapping]).destination_host.status,
            "ambiguous",
        )

        # Non-direct mapping rejected.
        indirect = DeviceIdentityMapping(**{**base_mapping.__dict__, "direct_collection": False})
        self.assertEqual(
            extract_auth_event(alert(3, raw, source="wazuh-lab"), device_mappings=[indirect]).destination_host.status,
            "ambiguous",
        )

        # Conflicting mappings for same (origin, source_key, agent_id).
        conflict_mapping = DeviceIdentityMapping(**{**base_mapping.__dict__, "canonical_host_id": "ub-02.corp.example.test"})
        self.assertEqual(
            extract_auth_event(alert(4, raw, source="wazuh-lab"), device_mappings=[base_mapping, conflict_mapping]).destination_host.status,
            "conflicting",
        )

        # Mapping conflicts with explicit host.id.
        with_host_id = deepcopy(raw)
        with_host_id["host"]["id"] = "different-device-id"
        self.assertEqual(
            extract_auth_event(alert(5, with_host_id, source="wazuh-lab"), device_mappings=[base_mapping]).destination_host.status,
            "conflicting",
        )

    def test_device_mapping_requires_positive_route_and_unique_canonical_scope(self):
        from dataclasses import replace
        from app.services.auth_events import DeviceIdentityMapping

        mapping = DeviceIdentityMapping("synthetic", "wazuh-lab", "003", "endpoint", "endpoint", "verified-endpoint", "journald", "49")
        raw = self.direct_linux()
        def resolve(value, mappings):
            return extract_auth_event(alert(1, value, source="wazuh-lab"), device_mappings=mappings).destination_host

        self.assertEqual(resolve(raw, [mapping]).status, "ambiguous")
        verified = replace(mapping, direct_collection=True)
        for variant in ("missing_protocol", "relayed_header", "forwarded_string", "missing_agent_host", "wrong_queue"):
            with self.subTest(variant=variant):
                bad = deepcopy(raw)
                if variant == "missing_protocol":
                    del bad["wazuh"]["protocol"]
                elif variant == "relayed_header":
                    bad["event"]["original"] = bad["event"]["original"].replace(" endpoint ", " different-device ")
                elif variant == "forwarded_string":
                    bad["event"]["forwarded"] = "true"
                elif variant == "wrong_queue":
                    bad["wazuh"]["protocol"]["queue"] = 57
                else:
                    del bad["wazuh"]["agent"]["host"]
                self.assertNotEqual(resolve(bad, [verified]).status, "resolved")

        collision = replace(verified, agent_id="004", canonical_host_id="VERIFIED-ENDPOINT")
        self.assertEqual(resolve(raw, [verified, collision]).status, "conflicting")
        self.assertEqual(resolve(raw, [verified, replace(collision, source_key="other")]).status, "resolved")
        native = deepcopy(raw)
        native["host"]["id"] = "local-id"
        self.assertEqual(resolve(native, [replace(verified, expected_host_id="local-id")]).status, "resolved")
        with self.assertRaises(ValueError):
            replace(verified, canonical_host_id="host-id:local-id")
        native["event"]["forwarded"] = True
        self.assertEqual(resolve(native, [replace(verified, expected_host_id="local-id")]).status, "ambiguous")

    def test_windows_upn_with_placeholder_domain_and_null_sid(self):
        raw = windows("4625", eid="upn-null-sid")
        raw["user"]["target"] = {"name": "alice@corp.example.test", "domain": "-", "id": "S-1-0-0"}
        raw["winlog"] = {
            "channel": "Security",
            "record_id": 9001,
            "event_data": {
                "TargetUserName": "alice@corp.example.test",
                "TargetDomainName": "-",
                "TargetUserSid": "S-1-0-0",
                "LogonType": "3",
            },
        }
        rec = record(1, raw, source="wazuh-lab")
        self.assertEqual(rec.target_account.status, "resolved")
        self.assertEqual(rec.target_account.value, "alice@corp.example.test")
        self.assertIsNone(rec.target_sid)
        self.assertIn("null_target_sid_s_1_0_0", rec.issues)

        # Bare username with placeholder domain "-" still fails closed.
        bare = deepcopy(raw)
        bare["user"]["target"]["name"] = "alice"
        bare["winlog"]["event_data"]["TargetUserName"] = "alice"
        self.assertNotEqual(record(2, bare, source="wazuh-lab").target_account.status, "resolved")

        # Conflicting real domain alongside UPN still fails closed.
        conflict = deepcopy(raw)
        conflict["user"]["target"]["domain"] = "other.example.test"
        conflict["winlog"]["event_data"]["TargetDomainName"] = "other.example.test"
        self.assertNotEqual(record(3, conflict, source="wazuh-lab").target_account.status, "resolved")

        # UPN and NetBIOS stay separate without explicit per-account mapping.
        nb = windows("4625", eid="nb-1")
        nb["user"]["target"] = {"name": "CORP\\alice"}
        nb["winlog"] = {
            "channel": "Security",
            "record_id": 9002,
            "event_data": {"TargetUserName": "CORP\\alice", "LogonType": "3"},
        }
        unmapped = build_auth_timelines([record(1, raw, source="wazuh-lab"), record(2, nb, source="wazuh-lab")])
        self.assertEqual(len(unmapped.timelines), 2)

    def test_account_alias_requires_verified_sid_and_compatible_real_domains(self):
        from dataclasses import replace
        from app.services.auth_events import AccountIdentityMapping

        sid = "S-1-5-21-1-2-3-1001"
        mapping = AccountIdentityMapping("synthetic", "wazuh-lab", "alice@corp.example.test", "CORP\\asmith", sid)
        raw = windows("4625")
        raw["user"]["target"] = {"name": mapping.upn, "domain": "CORP", "id": sid}
        raw["winlog"] = {"event_data": {"TargetDomainName": "corp.example.test", "TargetUserName": "asmith"}}

        def resolve(value, mappings=(mapping,), source="wazuh-lab"):
            return extract_auth_event(alert(1, value, source=source), account_mappings=mappings)

        raw["winlog"]["event_data"]["TargetUserName"] = "CORP\\asmith"
        self.assertEqual(resolve(raw).target_account.value, "corp\\asmith")
        qualified = deepcopy(raw)
        del qualified["winlog"]
        qualified["user"]["target"]["domain"] = "-"
        self.assertEqual(resolve(qualified, source="other-feed").target_account.value, mapping.upn)
        qualified["user"]["target"]["id"] = "S-1-0-0"
        self.assertEqual(resolve(qualified).target_account.value, mapping.upn)

        for variant in ("wrong_domain", "contradictory_sid", "unexpected_name"):
            bad = deepcopy(raw)
            if variant == "wrong_domain":
                bad["winlog"]["event_data"]["TargetDomainName"] = "OTHER"
            elif variant == "contradictory_sid":
                bad["winlog"]["event_data"]["TargetUserSid"] = "S-1-0-0"
            else:
                bad["winlog"]["event_data"]["TargetUserName"] = "CORP\\different"
            self.assertIsNone(resolve(bad).target_account.value, variant)
        collision = replace(mapping, upn="other@corp.example.test", sid="S-1-5-21-1-2-3-1002")
        self.assertEqual(resolve(raw, (mapping, collision)).target_account.status, "conflicting")
        with self.assertRaises(ValueError):
            replace(mapping, netbios_account="unqualified")


class MappedTimelineTests(IsolatedDatabase):
    def test_database_timeline_keeps_source_scope_and_thresholds_disabled(self):
        from app.services.auth_events import DeviceIdentityMapping

        migrate(self.engine)
        raw = ssh()
        raw["host"] = {"hostname": "endpoint"}
        raw["wazuh"]["agent"] = {"id": "003", "name": "endpoint", "host": {"hostname": "endpoint"}}
        raw["wazuh"]["protocol"] = {"location": "journald", "queue": "49"}
        raw["event"]["original"] = "Jan  2 01:02:03 endpoint sshd[42]: Failed password for Alice from 192.0.2.10 port 50000 ssh2"
        mapping = DeviceIdentityMapping("synthetic", "approved", "003", "endpoint", "endpoint",
                                        "stable-endpoint", "journald", "49", direct_collection=True)
        with Session(self.engine) as db:
            db.add_all([alert(1, raw, source="approved"), alert(2, raw, source="unapproved")])
            db.commit()
            kwargs = dict(origin="synthetic", start_utc=START, end_utc=END, device_mappings=[mapping])
            approved = build_auth_timelines_from_db(db, source_key="approved", **kwargs)
            unapproved = build_auth_timelines_from_db(db, source_key="unapproved", **kwargs)
            self.assertEqual(approved.timelines[0].primary_failure_record_count, 1)
            self.assertFalse(approved.timelines[0].entries[0].countable_for_threshold)
            self.assertFalse(approved.truncated)
            self.assertEqual(unapproved.timelines, ())
            self.assertEqual(unapproved.excluded_groups[0].reason, "incomplete_entities")
