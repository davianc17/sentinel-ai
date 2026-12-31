import json
import os
import ssl
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import httpx
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import BASE_DIR, database_url_for, resolve_data_dir
from app.migrations import SCHEMA_VERSION, migrate
from app.models import Alert, WazuhCheckpoint
from app.services.wazuh_config import WazuhConfig
from app.services.wazuh_ingestion import normalize_finding, poll, source_status
from app.services.wazuh_time import preserve_utc_nanos
from app.services.wazuh_transport import WazuhError, WazuhPitExpiredError, WazuhSearch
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


def pit_hit(document_id, timestamp, order, index="test-findings-000001"):
    return {
        "_index": index, "_id": document_id, "sort": [timestamp, order],
        "_source": fixture("same-event", timestamp),
    }


class PitFixture:
    """Apply each requested window/cursor against a frozen, per-PIT snapshot."""

    def __init__(self, findings):
        self.findings = findings
        self.snapshots = {}
        self.queries = []
        self.deleted = []
        self.created = 0

    @staticmethod
    def key(values):
        return preserve_utc_nanos(values[0]), values[1]

    def __call__(self, request):
        if request.method == "POST" and request.url.path.endswith("/_search/point_in_time"):
            assert request.url.params["allow_partial_pit_creation"] == "false"
            self.created += 1
            pit = f"pit-{self.created}"
            self.snapshots[pit] = (sorted(self.findings, key=lambda item: self.key(item["sort"])), None)
            return httpx.Response(200, json={"pit_id": pit, "_shards": {"failed": 0}})
        body = json.loads(request.content)
        if request.method == "DELETE" and request.url.path == "/_search/point_in_time":
            pit, = body["pit_id"]
            self.deleted.append(pit)
            self.snapshots.pop(pit, None)
            return httpx.Response(200, json={"pits": [{"pit_id": pit, "successful": True}]})
        assert request.method == "POST" and request.url.path == "/_search"
        assert request.url.params["allow_partial_search_results"] == "false"
        pit = body["pit"]["id"]
        self.queries.append(body)
        if pit not in self.snapshots:
            return httpx.Response(404)
        hits, saved_query = self.snapshots[pit]
        query = body["query"], body["sort"]
        assert saved_query is None or saved_query == query
        self.snapshots[pit] = hits, query
        limits = body["query"]["range"]["@timestamp"]
        after = body.get("search_after")
        matching = [
            item for item in hits
            if limits["gte"] <= self.key(item["sort"])[0] < limits["lt"]
            and (after is None or self.key(item["sort"]) > self.key(after))
        ]
        return page(*matching[:body["size"]])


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
        self.assertEqual(query["query"]["range"]["@timestamp"]["lt"], "2026-12-29T18:00:00.000000000Z")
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
        self.assertEqual(lower, "2026-12-29T17:58:00.000000000Z")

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
            self.assertEqual(db.exec_driver_sql("PRAGMA user_version").scalar_one(), SCHEMA_VERSION)

    def test_sentinel_data_dir_isolates_database_storage(self):
        with patch.dict(os.environ, {"SENTINEL_DATA_DIR": ""}, clear=False):
            self.assertEqual(resolve_data_dir(), BASE_DIR / "data")
        with TemporaryDirectory() as tmp:
            target = Path(tmp) / "isolated #store"
            with patch.dict(os.environ, {"SENTINEL_DATA_DIR": str(target)}, clear=False):
                resolved = resolve_data_dir()
                self.assertEqual(resolved, target.resolve())
                self.assertEqual(database_url_for(resolved).database, str(resolved / "sentinel.db"))
            cfg_path = Path(tmp) / "wazuh-test.json"
            cfg_path.write_text(json.dumps({
                "endpoint": "https://indexer.example.test:19200",
                "source_key": "wazuh-v5-test",
                "targets": ["wazuh-findings-v5-*"],
                "initial_from": "2026-12-30T00:00:00Z",
                "pagination_mode": "pit",
                "tie_breaker": "_shard_doc",
            }), encoding="utf-8")
            env = {**os.environ, "SENTINEL_DATA_DIR": str(target)}
            proc = subprocess.run(
                [sys.executable, "-B", "-m", "app.wazuh", "status", "--config", str(cfg_path)],
                cwd=str(BASE_DIR),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue((target / "sentinel.db").exists())
            self.assertEqual(json.loads(proc.stdout)["freshness"], "never_completed")
            api = subprocess.run(
                [sys.executable, "-B", "-c", """
from fastapi.testclient import TestClient
from app.database import engine, SessionLocal
from app.main import app
from app.migrations import SCHEMA_VERSION
from sqlalchemy import text
with TestClient(app) as client:
    assert client.get('/health').status_code == 200
with SessionLocal() as db:
    assert db.execute(text('PRAGMA user_version')).scalar_one() == SCHEMA_VERSION
    assert db.execute(text('PRAGMA foreign_keys')).scalar_one() == 1
    assert db.get_bind() is engine
"""],
                cwd=str(BASE_DIR), env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(api.returncode, 0, api.stderr)

    def test_pit_config_validation(self):
        valid = config(pagination_mode="pit", tie_breaker="_shard_doc", pit_keep_alive="5m")
        self.assertEqual(valid.pagination_mode, "pit")
        for bad in (
            {"pagination_mode": "pit", "tie_breaker": "event.doc_id"},
            {"pagination_mode": "search_after", "tie_breaker": "_shard_doc"},
            {"pagination_mode": "pit", "tie_breaker": "_shard_doc", "pit_keep_alive": "0m"},
            {"pagination_mode": "pit", "tie_breaker": "_shard_doc", "pit_keep_alive": "5d"},
            {"pagination_mode": "pit", "tie_breaker": "_shard_doc", "pit_keep_alive": "1h"},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                config(**bad)

    def test_fixed_validation_refuses_default_database_before_migration(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "validation.json"
            path.write_text(config(
                pagination_mode="pit", tie_breaker="_shard_doc",
                validation_until="2026-12-29T17:59:00Z",
            ).model_dump_json(), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-B", "-m", "app.wazuh", "status", "--config", str(path)],
                cwd=str(BASE_DIR), env={**os.environ, "SENTINEL_DATA_DIR": ""},
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("requires an isolated SENTINEL_DATA_DIR", proc.stderr)

    def test_pit_pagination_preserves_nanoseconds_and_closes_context(self):
        cfg = config(
            targets=["wazuh-findings-v5-*"],
            pagination_mode="pit",
            tie_breaker="_shard_doc",
            page_size=2,
            max_pages=2,
            pit_keep_alive="2m",
        )
        h1 = {
            "_index": ".ds-wazuh-findings-v5-windows-000001",
            "_id": "doc-1",
            "sort": [1798650231123456001, 0],
            "_source": fixture("dup-event", "2026-12-30T17:03:51.123456001Z", "high"),
        }
        h2 = {
            "_index": ".ds-wazuh-findings-v5-windows-000001",
            "_id": "doc-2",
            "sort": [1798650231123456789, 1],
            "_source": fixture("dup-event", "2026-12-30T17:03:51.123456789Z", "critical"),
        }
        h1["_source"]["event"] = {"doc_id": "shared-doc-id", "code": "4625"}
        h2["_source"]["event"] = {"doc_id": "shared-doc-id", "code": "4625"}

        requests = []

        def respond(request):
            requests.append((request.method, request.url.path, request.content))
            if request.url.path.endswith("/_search/point_in_time") and request.method == "POST":
                self.assertEqual(dict(request.url.params), {
                    "keep_alive": "2m", "allow_partial_pit_creation": "false",
                })
                return httpx.Response(200, json={"pit_id": "pit-token-123", "_shards": {"failed": 0}})
            if request.url.path == "/_search":
                self.assertEqual(dict(request.url.params), {"allow_partial_search_results": "false"})
                body = json.loads(request.content)
                self.assertEqual(body["pit"], {"id": "pit-token-123", "keep_alive": "2m"})
                self.assertEqual(body["sort"], [{"@timestamp": "asc"}, {"_shard_doc": "asc"}])
                if "search_after" not in body:
                    return page(h1, h2)
                self.assertEqual(body["search_after"], h2["sort"])
                return page()
            if request.url.path == "/_search/point_in_time" and request.method == "DELETE":
                return httpx.Response(200, json={"pits": [{"successful": True, "pit_id": "pit-token-123"}]})
            raise AssertionError(f"Unexpected request: {request.method} {request.url}")

        with WazuhSearch(cfg, transport=httpx.MockTransport(respond)) as search:
            result = poll(self.engine, search, now=lambda: datetime(2026, 12, 30, 18, tzinfo=timezone.utc))

        self.assertEqual(result["imported"], 2)
        self.assertTrue(result["window_completed"])
        self.assertEqual(result["newest_finding_at"], "2026-12-30T17:03:51.123456789Z")
        self.assertEqual([m for m, _, _ in requests], ["POST", "POST", "POST", "DELETE"])
        with Session(self.engine) as db:
            rows = db.scalars(select(Alert).order_by(Alert.id)).all()
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0].original_timestamp, "2026-12-30T17:03:51.123456001Z")
            self.assertEqual(rows[1].original_timestamp, "2026-12-30T17:03:51.123456789Z")
            self.assertNotEqual(rows[0].event_id, rows[1].event_id)

    def test_pit_expiration_closes_and_preserves_prior_pages(self):
        cfg = config(
            targets=["wazuh-findings-v5-*"],
            pagination_mode="pit",
            tie_breaker="_shard_doc",
            page_size=1,
            max_pages=2,
        )
        h1 = hit("doc-a", 0, index=".ds-wazuh-findings-v5-linux-000001")
        h1["sort"] = [1798650231123456000, 0]
        h1["_source"]["@timestamp"] = "2026-12-30T17:03:51.123456000Z"

        deleted = []

        def respond(request):
            if request.url.path.endswith("/_search/point_in_time") and request.method == "POST":
                return httpx.Response(200, json={"pit_id": "pit-expiring", "_shards": {"failed": 0}})
            if request.url.path == "/_search":
                body = json.loads(request.content)
                if "search_after" not in body:
                    return page(h1)
                return httpx.Response(404, json={"error": {"type": "search_context_missing_exception"}})
            if request.url.path == "/_search/point_in_time" and request.method == "DELETE":
                deleted.append(json.loads(request.content))
                return httpx.Response(404)
            raise AssertionError(request.url)

        with WazuhSearch(cfg, transport=httpx.MockTransport(respond)) as search:
            with self.assertRaises(WazuhPitExpiredError):
                poll(self.engine, search, now=lambda: datetime(2026, 12, 30, 18, tzinfo=timezone.utc))

        self.assertEqual(len(deleted), 1)
        self.assertEqual(self.alert_count(), 1)
        status = source_status(self.engine, cfg)
        self.assertTrue(status["window_in_progress"])
        self.assertIsNone(status["last_success_at"])

    def test_fixed_window_replay_and_dense_ties_across_invocations(self):
        start = "2026-12-29T17:00:00.000000001Z"
        end = "2026-12-29T17:00:00.000000004Z"
        tied = "2026-12-29T17:00:00.000000002Z"
        cfg = config(pagination_mode="pit", tie_breaker="_shard_doc",
                     initial_from=start, validation_until=end, page_size=2, max_pages=1)
        fake = PitFixture([
            pit_hit("before", "2026-12-29T17:00:00Z", 0),
            pit_hit("lower", start, 1),
            *(pit_hit(str(number), tied, number) for number in range(2, 7)),
            pit_hit("2", tied, 7, index="test-findings-000002"),
            pit_hit("upper", end, 8),
        ])

        def run_window():
            slices = []
            for _ in range(5):
                with WazuhSearch(cfg, transport=httpx.MockTransport(fake)) as search:
                    result = poll(self.engine, search, now=lambda: NOW)
                slices.append(result)
                if result["window_completed"]:
                    return slices
            self.fail("PIT did not make progress across page budgets")

        first = run_window()
        self.assertEqual([item["imported"] for item in first], [2, 2, 2, 1])
        self.assertEqual(first[-1]["completed_until"], end)
        self.assertEqual(fake.created, 1)
        self.assertEqual(fake.deleted, ["pit-1"])
        replay = run_window()
        self.assertEqual([item["imported"] for item in replay], [0, 0, 0, 0])
        self.assertEqual([item["duplicates"] for item in replay], [2, 2, 2, 1])
        self.assertEqual(self.alert_count(), 7)
        self.assertEqual(fake.deleted, ["pit-1", "pit-2"])
        self.assertTrue(all(query["query"]["range"]["@timestamp"] == {"gte": start, "lt": end}
                            for query in fake.queries))

    def test_expired_checkpoint_replays_frozen_bounds_with_reordered_rollover(self):
        cfg = config(pagination_mode="pit", tie_breaker="_shard_doc", max_pages=1, page_size=1)
        moment = "2026-12-29T17:30:00.000000002Z"
        earlier = "2026-12-29T17:30:00.000000001Z"
        fake = PitFixture([pit_hit("shared", moment, 7)])

        def run():
            with WazuhSearch(cfg, transport=httpx.MockTransport(fake)) as search:
                return poll(self.engine, search, now=lambda: NOW)

        self.assertEqual(run()["imported"], 1)
        # Simulate loss during downtime and different shard ordinals after rollover.
        fake.snapshots.clear()
        fake.findings = [pit_hit("shared", moment, 1),
                         pit_hit("shared", earlier, 2, index="test-findings-000002")]
        with self.assertRaises(WazuhPitExpiredError):
            run()
        with Session(self.engine) as db:
            saved = db.get(WazuhCheckpoint, cfg.source_key)
            self.assertIsNone(saved.cursor)
            self.assertIsNone(saved.pit_id)
            self.assertIsNone(saved.completed_until)
        self.assertEqual(run()["imported"], 1)
        self.assertNotIn("search_after", fake.queries[-1])
        self.assertEqual(fake.queries[-1]["query"], fake.queries[0]["query"])
        self.assertEqual(run()["duplicates"], 1)
        self.assertTrue(run()["window_completed"])
        self.assertEqual(self.alert_count(), 2)

    def test_keyboard_interrupt_keeps_prior_import_and_releases_pit(self):
        cfg = config(pagination_mode="pit", tie_breaker="_shard_doc", page_size=1, max_pages=2)
        fake = PitFixture([pit_hit("one", "2026-12-29T17:30:00.000000001Z", 1)])

        def interrupt(request):
            if request.url.path == "/_search" and "search_after" in json.loads(request.content):
                raise KeyboardInterrupt
            return fake(request)

        with WazuhSearch(cfg, transport=httpx.MockTransport(interrupt)) as search:
            with self.assertRaises(KeyboardInterrupt):
                poll(self.engine, search, now=lambda: NOW)
        self.assertEqual(fake.deleted, ["pit-1"])
        self.assertEqual(self.alert_count(), 1)
        with WazuhSearch(cfg, transport=httpx.MockTransport(fake)) as search:
            resumed = poll(self.engine, search, now=lambda: NOW)
        self.assertEqual((resumed["imported"], resumed["duplicates"]), (0, 1))
        self.assertTrue(resumed["window_completed"])

    def test_partial_pit_creation_releases_id_and_never_searches(self):
        cfg = config(pagination_mode="pit", tie_breaker="_shard_doc")
        with self.search([
            httpx.Response(200, json={"pit_id": "bad-pit", "_shards": {"failed": 1}}),
            httpx.Response(200, json={"pits": [{"pit_id": "bad-pit", "successful": False}]}),
        ], cfg) as search, self.assertLogs("app.services.wazuh_transport", level="WARNING") as logs:
            with self.assertRaisesRegex(WazuhError, "invalid Point in Time"):
                poll(self.engine, search, now=lambda: NOW)
        self.assertEqual([request.method for request in self.requests], ["POST", "DELETE"])
        self.assertNotIn("bad-pit", " ".join(logs.output))

    def test_stale_pit_writer_does_not_delete_a_shared_lease(self):
        cfg = config(pagination_mode="pit", tie_breaker="_shard_doc", max_pages=1, page_size=1)
        fake = PitFixture([pit_hit("first", "2026-12-29T17:30:00.000000001Z", 0)])
        with WazuhSearch(cfg, transport=httpx.MockTransport(fake)) as search:
            poll(self.engine, search, now=lambda: NOW)

        def competing_page(request):
            with WazuhSearch(cfg, transport=httpx.MockTransport(fake)) as search:
                self.assertTrue(poll(self.engine, search, now=lambda: NOW)["window_completed"])
            return page()

        with WazuhSearch(cfg, transport=httpx.MockTransport(competing_page)) as search:
            with self.assertLogs("app.services.wazuh_ingestion", level="WARNING"):
                with self.assertRaisesRegex(WazuhError, "checkpoint changed"):
                    poll(self.engine, search, now=lambda: NOW)
        self.assertEqual(fake.deleted, ["pit-1"])
        self.assertEqual(self.alert_count(), 1)

    def test_schema_v5_adds_pit_storage_and_preserves_legacy_checkpoint(self):
        cfg = config()
        with self.search([page(hit("one", "a"), hit("two", "b"))], cfg) as search:
            poll(self.engine, search, now=lambda: NOW)
        with self.engine.begin() as db:
            db.exec_driver_sql("ALTER TABLE wazuh_checkpoints DROP COLUMN pit_id")
            db.exec_driver_sql("PRAGMA user_version = 5")
        migrate(self.engine)
        migrate(self.engine)
        with Session(self.engine) as db:
            saved = db.get(WazuhCheckpoint, cfg.source_key)
            self.assertIsNone(saved.pit_id)
            self.assertEqual(saved.cursor, hit("two", "b")["sort"])

    def test_wazuh_v5_windows_and_linux_normalization_and_nanos_helper(self):
        self.assertEqual(
            preserve_utc_nanos("2026-12-30T19:03:51.123456789+02:00"),
            "2026-12-30T17:03:51.123456789Z",
        )
        self.assertEqual(
            preserve_utc_nanos("2026-12-30T17:03:51Z"),
            "2026-12-30T17:03:51.000000000Z",
        )

        win_hit = {
            "_index": ".ds-wazuh-findings-v5-windows-000001",
            "_id": "win-1",
            "_source": {
                "@timestamp": "2026-12-30T17:03:51.000000123Z",
                "wazuh": {
                    "agent": {"name": "DC-01", "host": {"hostname": "dc-01.corp.example.test"}},
                    "rule": {
                        "id": "uuid-win-rule",
                        "title": "Wazuh 5 Windows failed logon",
                        "level": "high",
                        "mitre": {
                            "tactic": {"name": ["Credential Access", "Defense Evasion"]},
                            "technique": {"id": ["T1110", "T1078"]},
                        },
                    },
                    "event": {"id": "non-unique-id"},
                    "integration": {"name": "windows"},
                },
                "event": {"code": "4625", "doc_id": "non-unique-doc-id"},
                "user": {"target": {"name": "demo.user"}},
                "source": {"ip": "192.0.2.50"},
            },
        }
        linux_minimal_hit = {
            "_index": ".ds-wazuh-findings-v5-linux-000001",
            "_id": "lin-1",
            "_source": {
                "@timestamp": "2026-12-30T17:03:51.000000456Z",
                "wazuh": {
                    "agent": {"name": "UB-01"},
                    "rule": {
                        "title": "Wazuh 5 SSH authentication notice",
                        "level": "informational",
                    },
                },
            },
        }
        win = normalize_finding(win_hit)
        self.assertEqual(win["severity"], "high")
        self.assertEqual(win["original_severity"], "high")
        self.assertEqual(win["hostname"], "dc-01.corp.example.test")
        self.assertEqual(win["username"], "demo.user")
        self.assertEqual(win["mitre_tactic"], "Credential Access, Defense Evasion")
        self.assertEqual(win["mitre_technique"], "T1110, T1078")
        self.assertEqual(win["original_timestamp"], "2026-12-30T17:03:51.000000123Z")

        lin = normalize_finding(linux_minimal_hit)
        self.assertEqual(lin["severity"], "informational")
        self.assertEqual(lin["agent_name"], "UB-01")
        self.assertIsNone(lin["hostname"])
        self.assertIsNone(lin["source_ip"])
        self.assertIsNone(lin["mitre_technique"])
        self.assertNotEqual(win["event_id"], lin["event_id"])
