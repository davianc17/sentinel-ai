# Sentinel AI coding-agent handoff

**Snapshot:** December 31, 2026 · `refactor/engineering-quality` · Targeted independent v1.0 release audit of `e101f52..fe2db76` and its corrective changes. Local single-user deployment only. Operational correlation and AI remain disabled.

Read [AGENTS.md](../AGENTS.md) for canonical instructions, architectural decisions, verified progress, and the roadmap. Use [benchmarks.md](benchmarks.md) for quantitative results and reproduction details, and [developer-guide.md](developer-guide.md) for a student-oriented walkthrough of the live codebase.

## Milestone and implementation status

| Milestone | Status |
|---|---|
| 1. Repository audit | Complete |
| 2. Reliable manual telemetry ingestion | Implemented and verified locally. Manual Wazuh JSON import validates size and batch limits, preserves evidence and origin, and deduplicates within a source namespace. Alert browsing uses a keyset cursor and the dashboard uses aggregate queries. |
| 3. Read-only Wazuh ingestion | Bounded live trial accepted on Wazuh 5.0.0 / OpenSearch 3.6.0. An operator imported 40 findings, replayed the same window with 40 duplicates and zero new rows, and checked the dashboard. A read-only SQLite check confirmed operational origin, uniqueness, completed checkpoint, and integrity. See the [acceptance record](wazuh-live-acceptance.md). |
| 4. SOC investigation and AI quality | Synthetic Linux SSH correlation and schema v8 AI history are verified offline. Two historical synthetic `qwen3:8b` runs are recorded in [benchmarks](benchmarks.md). Operational occurrence coverage remains open. |
| 5. Shared deployment and release | The release candidate supports local single-user Docker deployments. Shared deployment remains pending authentication, authorization, and evidence access auditing. |

## Final targeted release audit

- Scoped React assessment requests and state to the selected case. Failed assessment history loads leave deterministic detail and analyst review available.
- Retained terminal primary evidence in capped snapshots, marked omitted records, and enforced the required uncertainty for incomplete evidence. Verified assessment writes and the SQLite v7-to-v8 upgrade roll back on injected failures.
- Made Docker host Ollama an explicit opt-in. Outbound health and generation requests share bounded response handling and reject redirects. The Docker hostname preflight and subsequent connection resolve independently. This residual risk is accepted only with trusted local Docker DNS, networking, and provider.
- Reused the prior operator-run host Ollama and backup/restore acceptance. The independent Docker check used a separate project with host inference disabled and a fresh SQLite volume. nginx recovered when the backend received a new container address. No live Wazuh access or real-model rerun was required. See the [deployment guide](deployment.md).
- Final checks passed: 119 backend tests, four normalization fixtures,
  dependency consistency, frontend lint, both TypeScript projects, five
  frontend unit tests, the production build, and the Chromium case-switch
  regression (`node tests/correlation-assessment.browser.mjs <chromium-executable>`
  from `frontend` after building). Both Docker images built and ran as
  non-root with loopback bindings and the configured CPU and memory limits.
  The existing Starlette test transport and Vite bundle-size warnings remain.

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

## Latest verification — Consolidated correlation audit

- Backend with temporary SQLite and mocked providers: `python -B -m unittest discover -q` passed 110 tests. `python -B test_normalizer.py` passed 4/4, `python -B -m pip check` and `python -B -m app.wazuh --help` passed. The Starlette TestClient transport deprecation warning remains.
- Frontend: `npm.cmd run lint`, both `tsc --noEmit --incremental false` project checks, `npm.cmd test` (5 tests), and `npm.cmd run build` passed. The Vite chunk-size warning remains. Case-review interaction still needs browser-level regression coverage.
- `python -B evaluate_auth_rules.py --sizes 100 1000 5000 --runs 10 --warmups 2` passed all 13 labeled synthetic scenarios. Timing and dashboard query results are in the [benchmark record](benchmarks.md). Neither benchmark exercises operational data or model inference.
- Git whitespace checks passed. No live Wazuh or operational database access was needed.

## Previous verification (December 31, 2026 — Identity resolution)

This checkpoint covers the authentication event and timeline services,
regression tests, and updates to the foundation, validation, and handoff
documents. The corrected scoped device mapping resolved the Linux LAB
records. An exact UPN with placeholder domain evidence resolved the eight
Windows LAB failure records without equating them to LAB-01's successful
account scope. All four LAB counts matched the reported record counts.
The isolated SQLite digest, integrity, and foreign-key checks matched before
and after. All 136 rows were scanned and 50 timeline entries were returned.
No live Indexer connection was made. See the [sanitized revalidation](authentication-validation.md#isolated-identity-revalidation).

From `backend`, the project virtual environment passed `python -B -m unittest
discover -q` (89 tests, including 36 correlation tests), `python -B test_normalizer.py`
(4/4), and `python -B -m pip check`. The existing Starlette TestClient
transport deprecation warning remains.

## Previous verification (December 31, 2026 — Auth classification layer)

The review hardened Windows XML parsing, compared native and normalized
evidence, separated account representations, and required structured
original Linux messages for primary and companion classification. Record
counters remain observational. The [authentication validation record](authentication-validation.md)
distinguishes reported lab counts from synthetic checks. No live Indexer
call or operational database access was needed.

From `backend`, the project virtual environment passed `python -B -m unittest
discover -q` (83 tests, 30 correlation), `python -B test_normalizer.py` (4/4),
and `python -B -m pip check` with temporary SQLite. The suite still reports
the existing Starlette TestClient deprecation warning. `git diff --check`
passed. This checkpoint covers the authentication services, XML parser,
regression tests, validation and foundation documents, and this handoff.

## Previous verification (December 31, 2026)

The correlation foundation review passed `python -B -m unittest discover -q`
(69 tests, including 16 correlation tests), `python -B test_normalizer.py`
(4/4 fixtures), `python -B -m pip check`, and `python -B -m app.wazuh --help`
from `backend` using temporary SQLite and mocked providers. The Windows
backend suite ran outside the socket sandbox and still emits the existing
Starlette TestClient deprecation warning. A separate read-only check of the
isolated live-acceptance database recognized 17 authentication-related findings
among 40 operational rows. Seven had complete entities, and none established
a distinct authentication attempt. The validation database digest matched before
and after inspection. See the [aggregate results](correlation-foundation.md#operational-field-compatibility--read-only-review).

### Previous Wazuh acceptance verification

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
- Operational findings remain ineligible for AI inference. Broader model
  evaluation, live PIT expiry and rollover, effective role boundaries, and
  sustained ingestion performance remain unverified.
- Live Wazuh access, live tests, infrastructure changes, real-model evaluation, source-code refactors, commit, and push require separate approval.

## Handoff gate — operational correlation and AI

1. Start from [`auth_events.py`](../backend/app/services/auth_events.py) and
   [`auth_timeline.py`](../backend/app/services/auth_timeline.py). Their input
   is the stored [`Alert`](../backend/app/models.py); the output preserves
   evidence and exclusions in memory. Findings, underlying events, and
   distinct attempts are separate concepts. Rule v2 evaluates observed Linux
   SSH records in synthetic fixtures. Existing v1 case reviews stay attached
   to their historical records.
2. Before operational activation, implement a source-attested
   [occurrence-coverage contract](correlation-foundation.md#required-occurrence-coverage-contract-for-future-rules)
   with both receipt boundaries, stream scope, and validated late-arrival handling.
   Confirm an approved replay and activation procedure. Keep the operational gate closed.
3. For separately approved AI work, use synthetic cases with bounded evidence
   references and keep AI assessments separate from deterministic facts and
   analyst dispositions. Shared API access still requires authentication and
   authorization. No operational evidence may be sent to inference.

Further live testing and any API, schema, or infrastructure work require
separate approval. See the [foundation review](correlation-foundation.md) for
the contract and review findings.
