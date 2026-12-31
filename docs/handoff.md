# Sentinel AI coding-agent handoff

**Snapshot:** December 31, 2026 · `refactor/engineering-quality` · bounded live Wazuh validation accepted. The operator validated implementation commit `e5e8857`. This checkpoint records the results and leaves the implementation at that baseline.

Read [AGENTS.md](../AGENTS.md) for canonical instructions, architectural decisions, verified progress, and the roadmap. Use [benchmarks.md](benchmarks.md) for quantitative results and reproduction details, and [developer-guide.md](developer-guide.md) for a student-oriented walkthrough of the live codebase.

## Milestone and implementation status

| Milestone | Status |
|---|---|
| 1. Repository audit | Complete |
| 2. Reliable manual telemetry ingestion | Implemented and verified locally. Manual Wazuh JSON import validates size and batch limits, preserves evidence and origin, and deduplicates within a source namespace. Alert browsing uses a keyset cursor and the dashboard uses aggregate queries. |
| 3. Read-only Wazuh ingestion | Bounded live trial accepted on Wazuh 5.0.0 / OpenSearch 3.6.0. An operator imported 40 findings, replayed the same window with 40 duplicates and zero new rows, and checked the dashboard. A read-only SQLite check confirmed operational origin, uniqueness, completed checkpoint, and integrity. See the [acceptance record](wazuh-live-acceptance.md). |
| 4. SOC investigation and AI quality | Analyst review and Phase 4B/4C are verified offline. New investigations persist the evidence snapshot and version metadata. The UI and reports resolve observed values and display cited AI inferences. The synthetic mocked matrix is repeatable. Real-model evaluation and correlation remain open. |
| 5. Shared deployment and release | Pending. The repository defines CI jobs for both stacks. Clean installs and shared deployment were outside the local verification run. |

## Branch history before this checkpoint

The pre-trial work on `refactor/engineering-quality` preserved `main` at `67f89c3`. The following work preceded the operator's live trial.

- **M0 — Migration safety & index-collision fix:**
  - `backend/app/models.py` and `backend/app/migrations.py` (`SCHEMA_VERSION = 5`): aligned `Alert.agent_name` to `VARCHAR(255)` with an atomic, idempotent table rebuild for v1–v4 databases. Fixed an index-name collision bug discovered in self-review (`DROP INDEX IF EXISTS` for `Alert.__table__.indexes` inside `BEGIN IMMEDIATE` before `Alert.__table__.create()`), covered by an index-bearing v4 migration test in `backend/test_ingestion.py`.
- **M1 — Assets & Investigations query scalability (backward-compatible):**
  - Added `GET /api/assets` (SQLite aggregates + `ROW_NUMBER()` latest-finding window query) and `GET /api/investigations-page` (keyset pagination on `Investigation.id`, SQL `json_extract` search, and aggregate summary stats) in `backend/app/routers/alert_queries.py` and `backend/app/schemas.py`. Legacy `GET /api/alerts` and `GET /api/investigations` remain intact.
  - Updated `frontend/src/types/security.ts`, `services/api.ts`, `pages/Assets.tsx`, and `pages/Investigations.tsx` to consume the new endpoints.
  - Benchmarked in `backend/benchmark_assets_investigations.py` and logged in [benchmarks.md](benchmarks.md): at 5,000 synthetic alerts / 1,250 investigations, assets payload dropped **99.80%** (3.42 MB → 6.98 KB, 72.19 → 15.34 ms) and investigations payload dropped **98.83%** (1.07 MB → 12.51 KB, 27.07 → 3.32 ms).
- **M2 — Typed config, sanitized logging & defensive hardening:**
  - Added `backend/app/config.py` (`Settings`, `load_settings()`, `configure_logging()`), wired into `main.py`, `wazuh.py`, and `analyzer.py` (preserving existing test patch targets).
  - Added `SQLAlchemyError` rollback + sanitized type-only logging to `update_review()` (`503`) and `run_analysis()` (`500`) in `backend/app/routers/alerts.py`.
- **M3 — Frontend correctness, regression tests & CI parity:**
  - Updated `frontend/src/utils/report.ts` (`escapeMarkdownText`, `formatIncidentReport`) to include saved `status`, `disposition`, and escaped `analyst_notes`; added 5 `node:test` tests in `frontend/tests/report.test.ts`; wired `"test"` into `frontend/package.json` and `.github/workflows/ci.yml`.
  - Guarded invalid route params in `AlertInvestigation.tsx`, replaced hardcoded AI model labels in `Dashboard.tsx` and `Sidebar.tsx` with live `/health/ai` states, and fixed UTF-8 mojibake (`—`, `·`).
- **Skills & docs:** Created 7 canonical `.agents/skills/*/SKILL.md` skills (runtime discovery verified in Antigravity; on-disk format compatible with Gemini CLI/Codex CLI) and updated [developer-guide.md](developer-guide.md) and [benchmarks.md](benchmarks.md).

## December 30 Wazuh live-preparation review

- **High — PIT creation and advancement.** Corrected the partial-PIT creation
  parameter and bounded a failed creation by avoiding retries when the result
  is ambiguous. The page budget now leaves a PIT lease and its exact sort
  tuple in SQLite v6. The same PIT resumes inside a dense timestamp group.
  Expiry and handled interruption clear the cursor and replay the original
  unfinished window. Revision checks keep stale workers from closing a PIT
  owned by a newer checkpoint.
- **Medium — timestamp comparison and cleanup.** Connector bounds and freshness
  use nine-digit UTC timestamps. PIT sort tuples are forwarded unchanged and
  only their comparison values are normalized. Cleanup checks the documented
  per-PIT response and logs generic warnings. PID termination, a lost
  creation response, or failed cleanup can leave a lease until expiration.
- **Medium — validation isolation and replay.** SQLite paths use structured
  URLs. The fixed-window validation CLI requires an isolated data directory.
  Regression tests exercise CLI and API startup against a temporary store.
  The deterministic replay mock applies both requested boundaries, freezes
  each PIT and orders findings by the cursor. Across four bounded calls per
  pass, the first pass inserted seven findings and the second produced
  seven duplicates and zero inserts.
- **Checkpoint verified offline** with 53 backend tests, 4/4 normalizer fixtures,
  `pip check`, CLI help, frontend lint, both TypeScript checks, 5/5 frontend
  tests, production build, and `git diff --check`. The standard backend
  suite passed outside the Windows socket sandbox. The Starlette transport
  deprecation and Vite bundle-size warnings remain. The default database's
  SHA-256 digest matched before and after checkpoint verification.
- **Ready for a controlled trial once approved.** Confirm the deployed version,
  full target and backing-index visibility, uniform date-nanos mapping,
  private route, and certificate hostname and trust. Use a fresh external
  database and a small historical window as described in the
  [operator procedure](wazuh-connector.md#operator-controlled-bounded-live-ingestion-procedure).
  No live Indexer call or permission change was performed.

## Latest verification

On December 31, 2026, backend verification used temporary SQLite and mocked
providers. From `backend`, the virtual environment's Python passed
`-B -m unittest discover -q` (53 tests), `-B test_normalizer.py` (4/4 fixtures),
`-B -m pip check`, and `-B -m app.wazuh --help`. The restricted Windows run
stalled at TestClient startup and was stopped. The suite passed outside that
socket sandbox with the existing Starlette transport deprecation warning.

From `frontend`, `npm.cmd run lint`, both
`node node_modules/typescript/bin/tsc --noEmit --incremental false -p` checks
(`tsconfig.app.json` and `tsconfig.node.json`), `npm.cmd test` (5/5 tests), and
`npm.cmd run build` passed. Vite still warned about the chunk exceeding 500 kB.
The [benchmark record](benchmarks.md) separates operator-run live counts from
previous synthetic performance measurements.

The default application database digest matched the prior checkpoint. The
aggregate review opened only the external validation database and left its
digest unchanged. `git diff --check` passed during the documentation review.

## Limitations, dependencies, and approvals

- Manual export remains available alongside the accepted bounded live path. Repeated PIT loss
  before a full scan can force repeated replay. Documents outside the
  lookback or no longer retained upstream can be missed. The existing
  normalized alert timestamp and UI order remain microsecond-resolution.
  No scheduler is installed.
- The live SQLite database has not been upgraded by the agent. Before the first upgraded startup, stop Sentinel and back up `backend/data`. Test database changes only against isolated SQLite files.
- The paginated alert and investigation views provide deterministic cursors.
  Shared access controls and production serving remain pending.
- The default Wazuh AI assistant role's wildcard permissions are broader than
  the scoped read-only PIT permissions needed for this trial. Use a dedicated
  ingest identity and verify its effective assignments before polling.
- Operational findings remain ineligible for AI inference. Real local-model
  evaluation, live PIT expiry and rollover, effective role boundaries, and
  sustained ingestion performance remain unverified.
- Live Wazuh access, live tests, infrastructure changes, real-model evaluation, source-code refactors, commit, and push require separate approval.

## Next development task — deterministic correlation design

1. After approval, start with a read-only same-account authentication timeline
   around a selected alert. Define the required principal fields, a bounded
   UTC window, and how Windows and SSH rules and account identifiers qualify.
   Keep `origin` and `source_key` in scope. Explicitly decide how to handle
   missing principals, ambiguous domains, and repeated names across assets.
2. Use [`Alert`](../backend/app/models.py) as the stored event boundary. Its
   normalized fields include timestamp, agent, username, source IP, rule and
   event codes, origin, and source key. `Investigation` stores AI assessments
   and evidence snapshots. `WazuhCheckpoint` stores ingestion progress. Keep
   both out of correlation state. [`normalizer.py`](../backend/app/services/normalizer.py)
   defines the shared input shape, and [`wazuh_ingestion.py`](../backend/app/services/wazuh_ingestion.py)
   owns connector-specific persistence and finding identity.
3. Put matching logic in a deterministic service backed by a bounded SQLite
   projection. Keep query parameters and typed response models at the FastAPI
   boundary. Use [`alert_queries.py`](../backend/app/routers/alert_queries.py)
   and [`schemas.py`](../backend/app/schemas.py) as patterns for the query and
   response. Preserve the alert detail, review, and investigation API
   contracts. Use `(normalized_timestamp, id)` for deterministic ordering at
   the current microsecond resolution and return the linked alert IDs and
   match reason so analysts can inspect the evidence.
4. Test with isolated synthetic fixtures, including same-name principals in
   separate scopes, missing fields, timestamp ties, and time-window edges.
   Describe a match as related activity and leave causal conclusions to the
   analyst. Review query plans before adding an index or migration.

Further live testing requires separate approval. If approved, target PIT
expiry/recovery and rollover or verify role boundaries using a dedicated
identity and a fresh external database. The accepted fixed-window trial is
the starting evidence for the correlation design.
