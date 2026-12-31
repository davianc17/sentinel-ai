# Sentinel AI coding-agent handoff

**Snapshot:** December 30, 2026 · `refactor/engineering-quality` · Wazuh PIT recovery and fixed-window replay checkpoint, based on `7e3c0b7`

Read [AGENTS.md](../AGENTS.md) for canonical instructions, architectural decisions, verified progress, and the roadmap. Use [benchmarks.md](benchmarks.md) for quantitative results and reproduction details, and [developer-guide.md](developer-guide.md) for a student-oriented walkthrough of the live codebase.

## Milestone and implementation status

| Milestone | Status |
|---|---|
| 1. Repository audit | Complete |
| 2. Reliable manual telemetry ingestion | Implemented and verified locally. Manual Wazuh JSON import validates size and batch limits, preserves evidence and origin, and deduplicates within a source namespace. Alert browsing uses a keyset cursor and the dashboard uses aggregate queries. |
| 3. Read-only Wazuh ingestion | Offline implementation complete. The opt-in CLI uses verified TLS configuration, bounded read-only searches, source-scoped finding identity, SQLite v6 PIT checkpointing, retries, and freshness. Mocked tests passed. Self-hosted SIEM-01 compatibility and live access remain unverified. See the [connector reference](wazuh-connector.md) and [deployment verification checklist](../AGENTS.md#self-hosted-wazuh-connector-verification). |
| 4. SOC investigation and AI quality | Analyst review and Phase 4B/4C are verified offline. New investigations persist the evidence snapshot and version metadata. The UI and reports resolve observed values and display cited AI inferences. The synthetic mocked matrix is repeatable. Real-model evaluation and correlation remain open. |
| 5. Shared deployment and release | Pending. The repository defines CI jobs for both stacks. Clean installs and shared deployment were outside the local verification run. |

## Branch history before this checkpoint

Branch `refactor/engineering-quality` preserves `main` at `67f89c3`. No live Wazuh access, real-model evaluation, dependency additions, correlation, or database data edits were performed. Completed milestones on this branch:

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

## Independent Wazuh live-preparation review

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

On December 30, 2026 the checkpoint reran the offline backend suite with
mocked providers and temporary SQLite, then verified the frontend and Git diff.
The [benchmark record](benchmarks.md) contains the prior synthetic manual
import rerun. This documentation checkpoint adds no performance measurements.

## Limitations, dependencies, and approvals

- Manual export remains the verified lab ingestion path. Repeated PIT loss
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
  evaluation and live Indexer compatibility remain unverified.
- Live Wazuh access, live tests, infrastructure changes, real-model evaluation, source-code refactors, commit, and push require separate approval.

## Recommended next steps

1. With the lab operator, restart all four home lab VMs and reestablish the
   SSH tunnel. Use an endpoint hostname covered by the Indexer certificate.
2. After separate approval for live checks, verify the deployed OpenSearch
   version, compatible `date_nanos` mappings, TLS trust, and scoped PIT
   permissions on the selected streams and their backing indices.
3. Run the [bounded historical trial](wazuh-connector.md#operator-controlled-bounded-live-ingestion-procedure)
   using a fresh external `SENTINEL_DATA_DIR` and a nonempty, fixed window.
4. Validate checkpoint recovery, then replay the same bounds. Record
   sanitized counts for first-pass inserts, replay duplicates, and replay
   inserts. Require zero new inserts on a complete replay of unchanged
   upstream results.
5. Start Sentinel locally against the same external database. Verify real
   operational findings, origin, and timestamps through the dashboard and
   alert view. Keep operational AI inference disabled.
6. Begin correlation engine development only after successful live ingestion
   validation and approval to proceed.
