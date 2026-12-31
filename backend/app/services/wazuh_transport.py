"""Bounded, read-only access to the configured Wazuh indexer search API."""

import json
import logging
import ssl
from collections.abc import Callable
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from time import sleep

import httpx

from app.services.wazuh_config import WazuhConfig
from app.services.wazuh_time import preserve_utc_nanos

logger = logging.getLogger(__name__)


class WazuhError(RuntimeError):
    """A connector error whose message is safe to report locally."""


class WazuhPitExpiredError(WazuhError):
    """Raised when an OpenSearch Point in Time context is missing or expired."""


SortValue = str | int
TRANSIENT_STATUSES = {429, 500, 502, 503, 504}


class WazuhSearch:
    def __init__(
        self, config: WazuhConfig, *, auth: tuple[str, str] | None = None,
        transport: httpx.MockTransport | None = None,
        wait: Callable[[float], None] = sleep,
    ):
        self.config = config
        self.wait = wait
        self.path = f"/{','.join(config.targets)}/_search"
        self.pit_create_path = f"/{','.join(config.targets)}/_search/point_in_time"
        self.pit_delete_path = "/_search/point_in_time"
        self.pit_search_path = "/_search"
        self.client = httpx.Client(
            base_url=config.endpoint,
            auth=auth,
            headers={"Accept-Encoding": "identity"},
            verify=ssl.create_default_context(cafile=config.ca_file),
            trust_env=False,
            follow_redirects=False,
            timeout=config.timeout_seconds,
            transport=transport,
        )

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.client.close()

    def open_pit(self) -> str:
        cfg = self.config
        for attempt in range(cfg.retries + 1):
            retry_after = None
            try:
                with self.client.stream(
                    "POST", self.pit_create_path,
                    params={
                        "keep_alive": cfg.pit_keep_alive,
                        "allow_partial_pit_creation": "false",
                    },
                ) as response:
                    if response.status_code == 200:
                        return self._read_pit_id(response)
                    if response.status_code != 429:
                        raise WazuhError(f"Indexer refused PIT creation (HTTP {response.status_code})")
                    failure = f"Transient indexer response during PIT creation (HTTP {response.status_code})"
                    retry_after = response.headers.get("Retry-After")
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError):
                # The server could already have allocated a PIT whose ID we
                # never received. Let that lease expire instead of opening more.
                raise WazuhError("Indexer connection or response interrupted during PIT creation") from None
            except httpx.HTTPError:
                raise WazuhError("Indexer PIT response could not be read") from None

            if attempt == cfg.retries:
                raise WazuhError(failure) from None
            delay = min(0.5 * 2 ** attempt, cfg.max_backoff_seconds)
            if retry_after:
                delay = max(delay, self._retry_delay(retry_after))
            if delay > cfg.max_backoff_seconds:
                raise WazuhError("Indexer Retry-After exceeds the configured wait limit")
            self.wait(delay)

        raise AssertionError("Retry loop terminated unexpectedly")

    def close_pit(self, pit_id: str) -> None:
        try:
            with self.client.stream(
                "DELETE", self.pit_delete_path, json={"pit_id": [pit_id]}
            ) as response:
                if response.status_code == 200:
                    results = self._read_json(response)["pits"]
                    if not any(item["pit_id"] == pit_id and item["successful"] is True for item in results):
                        logger.warning("Indexer did not confirm PIT cleanup")
                elif response.status_code != 404:
                    logger.warning("PIT cleanup returned HTTP %s", response.status_code)
        except (httpx.HTTPError, WazuhError, ValueError, KeyError, TypeError, RecursionError) as error:
            logger.warning("PIT cleanup failed (%s)", type(error).__name__)

    def pit_page(
        self, pit_id: str, start: str, end: str, cursor: list[SortValue] | None
    ) -> list[dict]:
        cfg = self.config
        query: dict = {
            "size": cfg.page_size,
            "track_total_hits": False,
            "pit": {"id": pit_id, "keep_alive": cfg.pit_keep_alive},
            "query": {"range": {cfg.timestamp_field: {"gte": start, "lt": end}}},
            "sort": [{cfg.timestamp_field: "asc"}, {"_shard_doc": "asc"}],
        }
        if cursor is not None:
            query["search_after"] = cursor
        return self._execute_search(self.pit_search_path, query, cursor, is_pit=True)

    def page(self, start: str, end: str, cursor: list[SortValue] | None) -> list[dict]:
        cfg = self.config
        query = {
            "size": cfg.page_size,
            "track_total_hits": False,
            "query": {"range": {cfg.timestamp_field: {"gte": start, "lt": end}}},
            "sort": [{cfg.timestamp_field: "asc"}, {cfg.tie_breaker: "asc"}],
        }
        if cursor is not None:
            query["search_after"] = cursor
        return self._execute_search(self.path, query, cursor, is_pit=False)

    def _execute_search(
        self, path: str, query: dict, cursor: list[SortValue] | None, *, is_pit: bool
    ) -> list[dict]:
        cfg = self.config
        params = {"allow_partial_search_results": "false"}
        if not is_pit:
            params.update(ignore_unavailable="false", allow_no_indices="false")
        for attempt in range(cfg.retries + 1):
            retry_after = None
            try:
                with self.client.stream("POST", path, json=query, params=params) as response:
                    if response.status_code == 200:
                        return self._read_page(response, cursor, is_pit=is_pit)
                    if is_pit and response.status_code == 404:
                        raise WazuhPitExpiredError("Indexer Point in Time context expired or was not found")
                    if response.status_code not in TRANSIENT_STATUSES:
                        raise WazuhError(f"Indexer refused the search (HTTP {response.status_code})")
                    failure = f"Transient indexer response (HTTP {response.status_code})"
                    retry_after = response.headers.get("Retry-After")
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError):
                failure = "Indexer connection or response interrupted"
            except httpx.HTTPError:
                raise WazuhError("Indexer response could not be read") from None

            if attempt == cfg.retries:
                raise WazuhError(failure) from None
            delay = min(0.5 * 2 ** attempt, cfg.max_backoff_seconds)
            if retry_after:
                delay = max(delay, self._retry_delay(retry_after))
            if delay > cfg.max_backoff_seconds:
                raise WazuhError("Indexer Retry-After exceeds the configured wait limit")
            self.wait(delay)

        raise AssertionError("Retry loop terminated unexpectedly")

    def _read_pit_id(self, response: httpx.Response) -> str:
        pit_id = None
        try:
            payload = self._read_json(response)
            candidate = payload["pit_id"]
            if not isinstance(candidate, str) or not candidate.strip():
                raise ValueError
            pit_id = candidate
            failed = payload["_shards"]["failed"]
            if type(failed) is not int or failed != 0:
                raise ValueError
        except (KeyError, TypeError, ValueError, RecursionError):
            if pit_id is not None:
                self.close_pit(pit_id)
            raise WazuhError("Indexer returned an invalid Point in Time response") from None
        return pit_id

    @staticmethod
    def _retry_delay(value: str) -> float:
        try:
            if value.isascii() and value.isdecimal():
                return float(value)
            date = parsedate_to_datetime(value)
            return max(0, (date - datetime.now(timezone.utc)).total_seconds())
        except (ValueError, TypeError, OverflowError):
            return 0

    def _read_json(self, response: httpx.Response):
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise WazuhError("Indexer returned an unsupported content encoding")
        body = bytearray()
        for chunk in response.iter_bytes(chunk_size=65536):
            if len(body) + len(chunk) > self.config.max_response_bytes:
                raise WazuhError("Indexer response exceeds the configured byte limit")
            body.extend(chunk)
        return json.loads(body)

    def _read_page(
        self, response: httpx.Response, cursor: list[SortValue] | None, *, is_pit: bool
    ) -> list[dict]:
        try:
            payload = self._read_json(response)
            shard_status = payload["_shards"]
            hits = payload["hits"]["hits"]
            if (
                payload["timed_out"] is not False
                or payload.get("terminated_early", False) is not False
                or type(shard_status["failed"]) is not int
                or shard_status["failed"] != 0
                or not isinstance(hits, list)
                or len(hits) > self.config.page_size
            ):
                raise ValueError
            previous = self._sort_key(cursor, is_pit) if cursor is not None else None
            for hit in hits:
                current = self._sort_key(hit["sort"], is_pit)
                if previous is not None and current <= previous:
                    raise ValueError
                previous = current
        except (KeyError, TypeError, ValueError, RecursionError):
            raise WazuhError("Indexer returned an incomplete or invalid search page") from None
        return hits

    @staticmethod
    def _sort_key(values: list[SortValue], is_pit: bool) -> tuple[SortValue, SortValue]:
        if not isinstance(values, list) or len(values) != 2 or any(
            type(value) not in (str, int) for value in values
        ):
            raise ValueError
        timestamp, tiebreaker = values
        if is_pit and (type(tiebreaker) is not int or tiebreaker < 0):
            raise ValueError
        if isinstance(timestamp, str):
            timestamp = preserve_utc_nanos(timestamp)
        return timestamp, tiebreaker
