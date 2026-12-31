# Wazuh live integration acceptance — December 31, 2026

**Accepted for bounded, operator-run historical ingestion** on `refactor/engineering-quality` at `e5e8857`. The operator ran the live trial. The follow-up review inspected the connector and independently checked the isolated SQLite database without contacting the Indexer.

## Method and configuration

- A four-VM lab ran Wazuh 5.0.0 with OpenSearch 3.6.0 and three active monitored agents. The operator used an SSH tunnel and certificate-verified HTTPS. A dedicated ingest account searched all eight findings streams. The initial connectivity query reported 2,638 findings. PIT creation reported eight successful shards and zero failed shards, with no permission changes.
- The fixed window was `[2026-12-30 22:15, 22:35)` UTC. A separate upstream count reported 40 findings. The operator set a page size of 10, a two-page limit per invocation, and a five-minute PIT lease. A fresh external SQLite database was selected via `SENTINEL_DATA_DIR`. Both passes used the same source identity and bounds. [Reproduction procedure](wazuh-connector.md#operator-controlled-bounded-live-ingestion-procedure)
- An initial HTTP 401 cleared after the operator reentered credentials. Connector code and permissions stayed the same.

## Results against acceptance criteria

| Invocation per pass | Pages | First-pass inserts / duplicates | Replay inserts / duplicates | Window complete |
|---:|---:|---:|---:|---|
| 1 | 2 | 20 / 0 | 0 / 20 | No |
| 2 | 2 | 20 / 0 | 0 / 20 | No |
| 3 | 1 | 0 / 0 | 0 / 0 | Yes |
| **Total** | **5** | **40 / 0** | **0 / 40** | |

- **Bounded continuation and replay passed.** Import totals matched the separate upstream count. Both passes ended at the same exclusive boundary. The connector completes a window on the first short page, so four full pages required an empty fifth page. The invocations demonstrate continuation across the page budget. The final database cannot reconstruct the intermediate PIT state or confirm server-side PIT deletion.
- **Dashboard spot-check passed.** The operator confirmed filtering, asset representation, and individual finding details. The dashboard showed 40 operational findings across three assets, zero synthetic or unknown-origin findings, zero investigated findings, and zero high-priority findings.
- **Independent read-only verification passed.** Stock Python `sqlite3` (SQLite 3.49.1) opened the isolated schema-v6 database with URI `mode=ro` and `PRAGMA query_only=ON`. The check used aggregate queries, `PRAGMA integrity_check`, and `PRAGMA foreign_key_check`. It confirmed 40 operational rows, zero synthetic or unknown-origin rows, three distinct assets, zero investigation records, and 40 unique `(origin, source_key, event_id)` groups. All 40 keys matched the stored backing-index/document identity, and all 40 original timestamps had nonzero sub-microsecond digits and fell inside the window. The single source checkpoint matched the exclusive boundary at nine-digit precision, matched the newest finding at nine-digit precision, and had a recorded success time with its in-progress window, cursor, and PIT fields cleared. The integrity check returned `ok` with zero foreign-key violations. The database digest matched before and after inspection.

## Remaining limitations

- This was one fixed window on one deployment. The upstream comparison used a count, with no independent identity-by-identity comparison against the live Indexer. The trial exercised continuation between invocations while the lease was usable. Live PIT expiry, forced interruption, rollover, late arrivals, and repeated lease loss were outside the trial. Offline tests cover recovery paths. The full effective role scope and denied operations were not audited. The default Wazuh AI assistant wildcard role remains broader than the connector requires.
- Original timestamps and checkpoint comparisons preserve nanoseconds. Normalized alert times and UI ordering use microseconds. Findings outside the configured overlap or upstream retention can be missed. There is no scheduler.
- The trial measured counts and behavior. It collected no live latency or throughput timings. Operational findings remain ineligible for AI inference.
