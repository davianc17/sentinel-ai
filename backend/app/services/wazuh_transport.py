"""Bounded, read-only access to the configured Wazuh indexer search API."""

import json
import ssl
from collections.abc import Callable
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from time import sleep

import httpx

from app.services.wazuh_config import WazuhConfig


class WazuhError(RuntimeError):
    """A connector error whose message is safe to report locally."""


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

        for attempt in range(cfg.retries + 1):
            retry_after = None
            try:
                with self.client.stream(
                    "POST", self.path, json=query,
                    params={
                        "allow_partial_search_results": "false",
                        "ignore_unavailable": "false",
                        "allow_no_indices": "false",
                    },
                ) as response:
                    if response.status_code == 200:
                        return self._read_page(response, cursor)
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

    @staticmethod
    def _retry_delay(value: str) -> float:
        try:
            if value.isascii() and value.isdecimal():
                return float(value)
            date = parsedate_to_datetime(value)
            return max(0, (date - datetime.now(timezone.utc)).total_seconds())
        except (ValueError, TypeError, OverflowError):
            return 0

    def _read_page(self, response: httpx.Response, cursor: list[SortValue] | None) -> list[dict]:
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise WazuhError("Indexer returned an unsupported content encoding")
        body = bytearray()
        for chunk in response.iter_bytes(chunk_size=65536):
            if len(body) + len(chunk) > self.config.max_response_bytes:
                raise WazuhError("Indexer page exceeds the configured byte limit")
            body.extend(chunk)
        try:
            payload = json.loads(body)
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
            previous = cursor
            for hit in hits:
                sort_values = hit["sort"]
                if (
                    not isinstance(sort_values, list) or len(sort_values) != 2
                    or any(type(value) not in (str, int) for value in sort_values)
                    or (previous is not None and sort_values <= previous)
                ):
                    raise ValueError
                previous = sort_values
        except (KeyError, TypeError, ValueError, RecursionError):
            raise WazuhError("Indexer returned an incomplete or invalid search page") from None
        return hits
