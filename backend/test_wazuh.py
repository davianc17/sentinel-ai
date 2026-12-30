import json
import ssl
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import httpx
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.migrations import migrate
from app.models import Alert, WazuhCheckpoint
from app.services.wazuh_config import WazuhConfig
from app.services.wazuh_ingestion import poll, source_status
from app.services.wazuh_transport import WazuhError, WazuhSearch
from test_ingestion import IsolatedDatabase, fixture

NOW = datetime(2026, 12, 29, 18, tzinfo=timezone.utc)
DATA = dict(
    endpoint="https://indexer.example.test:9200",
    source_key="wazuh-test",
    targets=["wazuh-findings-v5-system-*", "wazuh-findings-v5-applications"],
    initial_from="2026-12-29T17:00:00Z",
    tie_breaker="finding_key",
    page_size=2,
    max_pages=1,
    safety_delay_seconds=0,
)


def config(**changes):
    return WazuhConfig.model_validate({**DATA, **changes})


def hit(document_id, key, index="test-findings-000001"):
    return {
        "_index": index,
        "_id": document_id,
        "sort": [1798565400123456789, key],
        "_source": fixture("same-source-event", "2026-12-29T17:30:00.123456789Z", 10),
    }


def page(*hits, failed=0, timed_out=False):
    return httpx.Response(200, json={
        "timed_out": timed_out,
        "_shards": {"failed": failed},
        "hits": {"hits": hits},
    })


class WazuhIntegrationTests(IsolatedDatabase):
    def setUp(self):
        super().setUp()
        migrate(self.engine)

    def search(self, responses, cfg=None):
        replies = iter(responses)
        self.requests = []
        self.waits = []

        def respond(request):
            self.requests.append(request)
            reply = next(replies)
            if isinstance(reply, Exception):
                raise reply
            return reply

        return WazuhSearch(
            cfg or config(), auth=("synthetic_reader", "synthetic_password"),
            transport=httpx.MockTransport(respond), wait=self.waits.append,
        )

    def alert_count(self):
        with Session(self.engine) as db:
            return db.scalar(select(func.count()).select_from(Alert))

    def test_config_rejects_insecure_origins_and_unscoped_targets(self):
        invalid = [
            {"endpoint": "http://indexer.example.test"},
            {"endpoint": "https://reader:secret@indexer.example.test"},
            {"endpoint": "https://indexer.example.test/other"},
            {"endpoint": "https://indexer.example.test:invalid"},
            {"endpoint": "https://indexer.example.test?x=y"},
            {"targets": ["*"]}, {"targets": ["_all"]}, {"targets": ["foo,bar"]},
            {"targets": ["../foo"]}, {"targets": ["foo", "foo"]},
            {"tie_breaker": "@timestamp"}, {"verify": False}, {"page_size": 501},
            {"initial_from": "2026-12-29T18:00:00"}, {"source_key": "manual"},
        ]
        for values in invalid:
            with self.subTest(values=values), self.assertRaises(ValidationError):
                config(**values)

    def test_tls_context_and_client_disable_redirects_and_environment_proxies(self):
        with patch("app.services.wazuh_transport.httpx.Client", wraps=httpx.Client) as create:
            with self.search([httpx.Response(302, headers={"Location": "https://other.example.test/"})]) as search:
                with self.assertRaisesRegex(WazuhError, "302"):
                    search.page("start", "end", None)
        options = create.call_args.kwargs
        self.assertTrue(options["verify"].check_hostname)
        self.assertEqual(options["verify"].verify_mode, ssl.CERT_REQUIRED)
        self.assertFalse(options["follow_redirects"])
        self.assertFalse(options["trust_env"])
        self.assertEqual(len(self.requests), 1)

    def test_resume_at_exact_cursor_and_keep_distinct_findings_across_rollover(self):
        first, second = hit("1", "a"), hit("2", "b")
        third = hit("1", "c", index="test-findings-000002")
        with self.search([page(first, second)]) as search:
            initial = poll(self.engine, search, now=lambda: NOW)
        self.assertEqual(initial["imported"], 2)
        self.assertFalse(initial["window_completed"])
        self.assertEqual(initial["freshness"], "never_completed")
        self.assertTrue(initial["window_in_progress"])

        with self.search([page(third)]) as search:
            resumed = poll(self.engine, search, now=lambda: NOW + timedelta(minutes=2))
        self.assertEqual(resumed["imported"], 1)
        self.assertTrue(resumed["window_completed"])
        self.assertEqual(resumed["freshness"], "fresh")
        request = self.requests[0]
        query = json.loads(request.content)
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.url.path, "/wazuh-findings-v5-applications,wazuh-findings-v5-system-*/_search")
        self.assertEqual(request.url.params["allow_partial_search_results"], "false")
        self.assertEqual(query["search_after"], second["sort"])
        self.assertEqual(query["query"]["range"]["@timestamp"]["lt"], "2026-12-29T18:00:00.000000Z")
        with Session(self.engine) as db:
            stored = db.scalars(select(Alert).order_by(Alert.id)).all()
            self.assertEqual(len({row.event_id for row in stored}), 3)
            self.assertEqual(stored[0].raw_document, first)
            self.assertEqual(stored[0].original_timestamp, "2026-12-29T17:30:00.123456789Z")
            self.assertTrue(all(row.origin == "operational" for row in stored))

    def test_overlapping_window_replays_idempotently_and_finds_late_hit(self):
        original = hit("1", "a")
        original["_source"]["@timestamp"] = "2026-12-29T17:59:59Z"
        with self.search([page(original)]) as search:
            poll(self.engine, search, now=lambda: NOW)
        late = hit("late", "b")
        late["_source"]["@timestamp"] = "2026-12-29T17:59:59Z"
        with self.search([page(original, late), page()], config(max_pages=2)) as search:
            result = poll(self.engine, search, now=lambda: NOW + timedelta(seconds=30))
        self.assertEqual((result["imported"], result["duplicates"], self.alert_count()), (1, 1, 2))
        lower = json.loads(self.requests[0].content)["query"]["range"]["@timestamp"]["gte"]
        self.assertEqual(lower, "2026-12-29T17:58:00.000000Z")

    def test_freshness_distinguishes_quiet_success_and_stale_source(self):
        cfg = config(stale_after_seconds=10)
        with self.search([page()], cfg) as search:
            result = poll(self.engine, search, now=lambda: NOW)
        self.assertEqual(result["freshness"], "fresh")
        self.assertIsNone(result["newest_finding_at"])
        self.assertEqual(source_status(
            self.engine, cfg, now=lambda: NOW + timedelta(seconds=10)
        )["freshness"], "stale")
        with self.assertRaisesRegex(WazuhError, "different query"):
            source_status(self.engine, config(targets=["other-findings"]))

    def test_malformed_or_partial_page_does_not_advance_checkpoint(self):
        malformed = hit("1", "a")
        del malformed["_source"]
        replies = [
            page(malformed), page(hit("1", "a"), failed=1), page(timed_out=True),
            page(hit("1", "b"), hit("2", "a")), page(hit("1", "a"), hit("2", "a")),
            httpx.Response(200, content=b"not-json"),
        ]
        for reply in replies:
            with self.subTest(reply=reply), self.search([reply]) as search:
                with self.assertRaises(WazuhError):
                    poll(self.engine, search, now=lambda: NOW)
        self.assertEqual(self.alert_count(), 0)
        self.assertIsNone(source_status(self.engine, config())["completed_until"])

    def test_response_byte_limit_is_enforced(self):
        with self.search([httpx.Response(200, content=b"x" * 1025)], config(max_response_bytes=1024)) as search:
            with self.assertRaisesRegex(WazuhError, "byte limit"):
                poll(self.engine, search, now=lambda: NOW)
        self.assertEqual(self.alert_count(), 0)

    def test_retry_backoff_replays_the_same_request_and_honors_retry_after(self):
        with self.search([
            httpx.ReadTimeout("mock timeout"),
            httpx.Response(429, headers={"Retry-After": "3"}),
            page(hit("1", "a")),
        ]) as search:
            self.assertEqual(poll(self.engine, search, now=lambda: NOW)["imported"], 1)
        self.assertEqual(self.waits, [0.5, 3])
        self.assertEqual(len({request.content for request in self.requests}), 1)

    def test_no_retry_for_auth_and_refuses_over_budget_retry_after(self):
        for response in (httpx.Response(401), httpx.Response(403),
                         httpx.Response(429, headers={"Retry-After": "60"})):
            with self.subTest(status=response.status_code), self.search([response]) as search:
                with self.assertRaises(WazuhError):
                    poll(self.engine, search, now=lambda: NOW)
            self.assertEqual(self.waits, [])
        with self.search([httpx.Response(503)] * 3) as search:
            with self.assertRaisesRegex(WazuhError, "503"):
                poll(self.engine, search, now=lambda: NOW)
        self.assertEqual(self.waits, [0.5, 1.0])

    def test_database_error_rolls_back_page_and_cursor_then_replays(self):
        with self.engine.begin() as db:
            db.exec_driver_sql("""
                CREATE TRIGGER reject_critical BEFORE INSERT ON alerts
                WHEN NEW.severity = 'critical'
                BEGIN SELECT RAISE(ABORT, 'mock storage failure'); END
            """)
        second = hit("2", "b")
        second["_source"]["wazuh"]["rule"]["level"] = "critical"
        first = hit("1", "a")
        with self.search([page(first, second)]) as search:
            with self.assertRaises(IntegrityError):
                poll(self.engine, search, now=lambda: NOW)
        self.assertEqual(self.alert_count(), 0)
        self.assertFalse(source_status(self.engine, config())["window_in_progress"])
        with self.engine.begin() as db:
            db.exec_driver_sql("DROP TRIGGER reject_critical")
        with self.search([page(first, second)]) as search:
            self.assertEqual(poll(self.engine, search, now=lambda: NOW)["imported"], 2)
        self.assertNotIn("search_after", json.loads(self.requests[0].content))

    def test_concurrent_checkpoint_change_rejects_stale_page(self):
        def respond(_):
            with Session(self.engine) as db, db.begin():
                checkpoint = db.get(WazuhCheckpoint, config().source_key)
                checkpoint.revision += 1
            return page(hit("1", "a"))

        with WazuhSearch(config(), transport=httpx.MockTransport(respond)) as search:
            with self.assertRaisesRegex(WazuhError, "checkpoint changed"):
                poll(self.engine, search, now=lambda: NOW)
        self.assertEqual(self.alert_count(), 0)

    def test_schema_v1_upgrade_preserves_stored_alerts(self):
        with self.search([page(hit("1", "a"))]) as search:
            poll(self.engine, search, now=lambda: NOW)
        with self.engine.begin() as db:
            WazuhCheckpoint.__table__.drop(db)
            db.exec_driver_sql("PRAGMA user_version = 1")
        migrate(self.engine)
        migrate(self.engine)
        self.assertEqual(self.alert_count(), 1)
        self.assertEqual(source_status(self.engine, config())["freshness"], "never_completed")
        with self.engine.connect() as db:
            self.assertEqual(db.exec_driver_sql("PRAGMA user_version").scalar_one(), 4)
