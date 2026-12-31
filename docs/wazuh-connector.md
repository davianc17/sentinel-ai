# Wazuh 5.0 Findings Connector & Live Validation Procedure

The connector is an opt-in local CLI for a self-hosted **Wazuh 5.0.0 / OpenSearch 3.6.0** indexer. Offline tests use mocked OpenSearch responses and temporary SQLite databases. On December 31, 2026, an operator completed a 40-finding historical ingestion and an identical replay with zero new inserts. A read-only SQLite check confirmed the final state. The FastAPI application starts without polling, and manual JSON import remains available. [Live acceptance record](wazuh-live-acceptance.md)

## Configuration

Keep the local JSON configuration outside the repository. The example uses a
placeholder hostname. The hostname used through a tunnel must match the
indexer certificate. A forwarded listener on `localhost` works only if the
certificate covers that name.

```json
{
  "endpoint": "https://indexer.example.test:19200",
  "source_key": "wazuh-v5-lab",
  "targets": ["wazuh-findings-v5-*"],
  "initial_from": "2026-12-30T00:00:00Z",
  "timestamp_field": "@timestamp",
  "pagination_mode": "pit",
  "tie_breaker": "_shard_doc",
  "pit_keep_alive": "2m",
  "ca_file": "C:/Users/<you>/.sentinel/root-ca.pem",
  "page_size": 100,
  "max_pages": 5,
  "overlap_seconds": 120,
  "safety_delay_seconds": 30,
  "stale_after_seconds": 600
}
```

| Setting | Behavior |
|---|---|
| `endpoint`, `ca_file` | HTTPS origin without inline credentials, query, or path. TLS verifies the certificate chain and hostname against system trust or the configured CA bundle. |
| `source_key`, `targets` | Stable `wazuh-…` namespace per feed. Up to 10 explicit index names or prefix-scoped trailing wildcard patterns (`wazuh-findings-v5-*`). Changing identity requires a new `source_key`. |
| `pagination_mode`, `tie_breaker`, `pit_keep_alive` | `"pit"` uses `[timestamp, _shard_doc]` and retains its checkpoint across bounded invocations. Keep-alive defaults to 2 minutes and is capped at 15 minutes. `"search_after"` uses a caller-supplied stable, unique tie-breaker. |
| `initial_from`, `timestamp_field`, `validation_until` | Offset-aware ISO-8601 bounds retain nine fractional digits. Verify one compatible `date_nanos` mapping across all target backing indices. For a fixed-window validation in PIT mode, add an exclusive `validation_until` later than `initial_from` and at or before the safety cutoff. Each completed pass can then replay the same bounds. |
| `page_size`, `max_pages`, `max_response_bytes` | Defaults: 100 docs/page, 10 pages/run, 5 MiB/response (max: 500, 100, 10 MiB). Identity encoding enforced. |
| `timeout_seconds`, `retries`, `max_backoff_seconds` | Defaults: 10s HTTP timeout, 2 retries, 15s backoff cap. Honors bounded `Retry-After`. Never retries 401/403. |
| `overlap_seconds`, `safety_delay_seconds`, `stale_after_seconds` | Controls late-arrival lookback window, lag behind wall clock, and freshness threshold. |

## OpenSearch 3.6 compatibility and permissions

For `"pagination_mode": "pit"` against `wazuh-findings-v5-*` (and its backing indices `.ds-wazuh-findings-v5-*`), the dedicated least-privilege role should allow:

- `indices:data/read/search`
- `indices:data/read/point_in_time/create`
- `indices:data/read/point_in_time/delete`

Scope these permissions to the selected streams and their backing indices. The
connector does not call the shard-discovery API, list all PITs, or delete all
PITs. In the accepted deployment, a dedicated account searched all eight
findings streams and created a PIT across eight shards with zero failures and
no permission changes. Verify effective role scope and backing-index visibility
for each installation. The trial verified successful access and did not audit
denied operations. [OpenSearch 3.6 PIT API and permissions](https://docs.opensearch.org/3.6/api-reference/search-apis/point-in-time-api/)

The default Wazuh AI assistant wildcard role grants broader access than the
connector requires. Verify that the dedicated ingest identity receives only
its intended scoped permissions before the live trial.

The connector creates PITs with `allow_partial_pit_creation=false` and
searches `/_search` with `allow_partial_search_results=false`. It forwards
the original sort tuple under `search_after` with the same query and PIT ID.
OpenSearch introduced `_shard_doc` tie-breaking in 3.3. [OpenSearch PIT pagination](https://docs.opensearch.org/3.6/search-plugins/searching-data/point-in-time/) · [OpenSearch 3.3 release notes](https://github.com/opensearch-project/OpenSearch/blob/main/release-notes/opensearch.release-notes-3.3.0.md)

## Database Isolation (`SENTINEL_DATA_DIR`)

Set `SENTINEL_DATA_DIR` in the process environment before starting either
the API or the CLI. Both migrate and use the database selected at import
time. Changing the environment of a running application does not switch
its database. Use an absolute, fresh directory outside the repository for
validation. The fixed-window CLI rejects the default database path and
aliases to that database. `status` is local-only and can initialize or
migrate the selected database.

## Operator-Controlled Bounded Live-Ingestion Procedure

After separate approval for live validation, run from `backend/` with the
virtual environment active and the approved route and TLS identity ready.

1. **Choose an isolated database directory and credentials (never commit or paste passwords into JSON):**
   ```powershell
   $env:SENTINEL_DATA_DIR = "C:\path\to\isolated-validation-data"
   $env:SENTINEL_WAZUH_USERNAME = Read-Host "Wazuh read-only account username"
   $wazuhSecure = Read-Host "Wazuh password" -AsSecureString
   $wazuhBstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($wazuhSecure)
   try {
       $env:SENTINEL_WAZUH_PASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($wazuhBstr)
   } finally {
       [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($wazuhBstr)
       $wazuhSecure.Dispose()
   }
   ```

2. **Inspect local checkpoint state first (no network call):**
   ```powershell
   .\.venv\Scripts\python.exe -m app.wazuh status --config "C:\path\to\wazuh-validation.json"
   ```
   Expected on first run: `"freshness": "never_completed"`, `"window_in_progress": false`.

3. **Run a fixed-window pass.** Select a quiet, historical, nonempty range
   using `initial_from` and `validation_until`. Use one dedicated source key
   in the isolated database for both passes.
   ```powershell
   .\.venv\Scripts\python.exe -m app.wazuh poll --config "C:\path\to\wazuh-validation.json"
   ```
   Repeat promptly before the PIT lease expires until `window_completed` is
   true. Sum `imported` across the pass and require a positive count. Imported
   findings receive `origin = "operational"` and are excluded from local AI
   inference.

4. **Replay the same bounds and identity.** Run the identical configuration
   again to completion. For unchanged upstream results, require zero new
   inserts, a duplicate total equal to first-pass inserts, and the same
   `completed_until`. An empty first pass or a changing upstream result set
   leaves the trial inconclusive. Use a window that can complete between PIT
   losses for comparable counts.
   An exact multiple of the configured page size needs one last empty page
   to mark the window complete.

5. **Inspect checkpoint & failure recovery:**
   - Re-run `status` to confirm `completed_until` and `last_success_at` advance only when `window_completed` is `true`.
   - A page-budget exit leaves a renewable PIT ID and cursor in SQLite.
   - A handled error or interrupt clears the saved lease and tries to delete
     the PIT. The next invocation replays the entire unfinished window if
     the lease was lost. Previously committed findings deduplicate atomically.
   - For independent post-run inspection, use SQLite in read-only mode against
     the isolated database. Compare aggregate row and identity counts, verify
     the completion boundary and cleared local state, and run integrity and
     foreign-key checks. Avoid `status` for this inspection because it can
     initialize or migrate its selected store. Keep raw findings and PIT
     identifiers out of the verification output.

6. **Clear credentials from the shell session when finished:**
   ```powershell
   Remove-Item Env:SENTINEL_WAZUH_PASSWORD, Env:SENTINEL_WAZUH_USERNAME -ErrorAction SilentlyContinue
   ```

## Identity, Precision, and Deduplication Guarantees

- `wazuh.event.id` and `event.doc_id` are **not guaranteed unique** across Wazuh 5.0 findings. The connector derives the deduplication key from `sha256([_index, _id])` inside the `source_key` namespace while keeping all original identifiers untouched in `raw_document` and `raw_data`.
- Original `@timestamp` strings stay untouched in `Alert.original_timestamp`
  and raw JSON. Connector bounds and freshness comparisons preserve all nine
  digits. The existing normalized alert timestamp and UI ordering still use
  microsecond precision.
- A PIT cursor is usable only with the PIT ID recorded with it. Resuming that
  PIT can progress through timestamp groups larger than a page budget.
  Losing the lease restarts the entire unfinished window with a new PIT.
  A successful scan must eventually finish within one renewable PIT lifetime.
- Completion and handled failures release the PIT where possible. After a
  forced exit, the saved lease can still be resumed while valid. A context
  whose ID was never received or whose cleanup failed is left to expire.
- A PIT freezes the index contents at creation. Rollover and late arrivals
  become visible in a new PIT. Events outside the configured overlap or
  expired upstream retention can be missed. The local validation database
  holds operational findings and PIT IDs, so restrict access to it and keep
  it out of version control.
