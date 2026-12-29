# Wazuh findings connector

The connector is an opt-in local CLI for a self-hosted Wazuh indexer. It has been verified with a mocked indexer and temporary SQLite databases. Live compatibility remains pending. The FastAPI application starts without polling, and the existing manual import remains available. See [the deployment verification checklist](../AGENTS.md#self-hosted-wazuh-connector-verification) before configuring a live source.

## Configuration

Use one local JSON file per feed. This example uses a reserved example hostname and a hypothetical sortable field. Choose the endpoint, index targets, and field mappings for the approved deployment.

```json
{
  "endpoint": "https://indexer.example.test:9200",
  "source_key": "wazuh-lab-findings",
  "targets": ["wazuh-findings-v5-system-activity"],
  "initial_from": "2026-12-29T17:00:00Z",
  "timestamp_field": "@timestamp",
  "tie_breaker": "finding_sort_key",
  "ca_file": "C:/path/to/lab-ca.pem",
  "page_size": 100,
  "max_pages": 10,
  "overlap_seconds": 120,
  "safety_delay_seconds": 30,
  "stale_after_seconds": 600
}
```

| Setting | Behavior |
|---|---|
| `endpoint`, `ca_file` | HTTPS origin without inline credentials, query or path. TLS verifies the certificate chain and hostname with system trust or the supplied PEM CA bundle. An explicitly relative CA path resolves against the CLI working directory. |
| `source_key`, `targets` | Reserve a stable `wazuh-…` namespace per feed. Supply up to 10 explicit index or alias names or prefix-scoped trailing wildcard patterns. A previously used source key stays bound to its endpoint, targets, initial bound, and sort fields. Changing feed identity requires a deliberate new namespace. |
| `initial_from`, `timestamp_field`, `tie_breaker` | Start at an explicitly chosen offset-aware timestamp. The configured timestamp field must support date ranges and sorting. The tie-breaker must be sortable and make the pair unique across all targeted indices. Verify the returned sort types and field mappings before live use. |
| `page_size`, `max_pages`, `max_response_bytes` | Default to 100 findings per page, 10 pages per invocation, and 5 MiB per response. The upper bounds are 500 findings, 100 pages, and 10 MiB. The client requests identity response encoding. |
| `timeout_seconds`, `retries`, `max_backoff_seconds` | Default to a 10-second HTTP operation timeout, two retries, and a 15-second backoff budget per wait. The connector retries connection and read interruption, 429, and selected 5xx statuses. It honors a valid bounded `Retry-After` and aborts if the server requests a longer wait than configured. |
| `overlap_seconds`, `safety_delay_seconds`, `stale_after_seconds` | Control how far the next search looks back, how far the window end lags wall time, and when the most recent completed window is considered stale. |

## Local commands

From `backend` with the virtual environment active:

```powershell
python -B -m unittest test_wazuh -v
python -m app.wazuh --help
python -m app.wazuh status --config <local-config.json>
```

`status` reads local SQLite state and never contacts the indexer. Both CLI commands can apply the SQLite migration to the app's local database. Stop the application and back up `backend/data` before the first upgraded startup or CLI invocation.

After **separate live approval**, the `poll` subcommand uses the same config argument and a read-only identity supplied to the process through `SENTINEL_WAZUH_USERNAME` and `SENTINEL_WAZUH_PASSWORD`. Keep credentials outside JSON and version control. Polling is one-shot. No scheduler is installed. The only remote operation is a search against the configured targets; redirects and environment proxies are disabled.

## Identity, checkpoint, and freshness

- A hit must contain `_index`, `_id`, and `_source`, and meet the existing finding schema for `@timestamp`, `wazuh.rule.title`, and `wazuh.agent.name`. The normalized alert uses an opaque finding ID derived from the backing index and document ID within the configured source namespace. Original finding and event identifiers, sort values, and raw evidence remain in the stored hit. Connected findings are marked operational, which excludes them from new AI inference.
- A poll freezes its time bounds and resumes from the last committed `search_after` tuple when a page budget is exhausted. Page writes and checkpoint updates use one SQLite transaction. A version check rejects a stale concurrent runner. A malformed or partial page fails closed. Previously committed pages remain durable.
- Status reports the last fully completed search window and its success time separately from the newest finding time. A successful empty search can be fresh. An unfinished search window never updates the last success time.

## Remaining deployment checks

The current pagination method is stateless `search_after` with an overlap window. It is suitable for replay-safe local writes, but does not provide a fixed index snapshot. Documents appearing behind the cursor can be found on a later overlapping poll if they fall within the overlap and remain retained. Earlier arrivals can be missed. Verify rollout behavior, mapping precision, tie-breaker uniqueness, and typical arrival delay before selecting production settings or deciding whether a snapshot-based method is needed. [OpenSearch pagination semantics](https://docs.opensearch.org/latest/search-plugins/searching-data/paginate/)

Also verify the approved host route, certificate SAN and CA, exact findings targets and backing indices, and scoped read permission. No live endpoint, credentials, or infrastructure are required for the mocked suite.
