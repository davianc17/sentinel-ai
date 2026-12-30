# Sentinel AI coding-agent handoff

**Snapshot:** December 30, 2026 · `refactor/engineering-quality` (branched from `main` at `67f89c3`) · Audit, skills, and developer guide (uncommitted)

Read [AGENTS.md](../AGENTS.md) for canonical instructions, architectural decisions, verified progress, and the roadmap. Use [benchmarks.md](benchmarks.md) for quantitative results and reproduction details, and [developer-guide.md](developer-guide.md) for a student-oriented walkthrough of the live codebase.

## Milestone and implementation status

| Milestone | Status |
|---|---|
| 1. Repository audit | Complete |
| 2. Reliable manual telemetry ingestion | Implemented and verified locally. Manual Wazuh JSON import validates size and batch limits, preserves evidence and origin, and deduplicates within a source namespace. Alert browsing uses a keyset cursor and the dashboard uses aggregate queries. |
| 3. Read-only Wazuh ingestion | Offline implementation complete. The opt-in Wazuh CLI has validated TLS/configuration, bounded read-only searches, source-scoped finding identity, SQLite v2 checkpointing, retries, and freshness. Mocked tests passed. Self-hosted SIEM-01 compatibility and live access remain unverified. See the [connector reference](wazuh-connector.md) and [deployment verification checklist](../AGENTS.md#self-hosted-wazuh-connector-verification). |
| 4. SOC investigation and AI quality | Analyst review and Phase 4B/4C are verified offline. New investigations persist the evidence snapshot and version metadata. The UI and reports resolve observed values and display cited AI inferences. The synthetic mocked matrix is repeatable. Real-model evaluation and correlation remain open. |
| 5. Shared deployment and release | Pending. The repository defines CI jobs for both stacks. Clean installs and shared deployment were outside the local verification run. |

## Current branch work (uncommitted)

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

## Latest verification (December 30, 2026)

- Backend: **41/41** unit & HTTP tests passed in 1.072s, **4/4** normalizer fixtures passed, `pip check` clean.
- Frontend: ESLint, both `tsc --noEmit` checks, **5/5** `npm.cmd test` report tests, and `npm.cmd run build` passed.
- Known warnings: Starlette `TestClient` `httpx2` deprecation warning; Vite >500 kB chunk warning.

## Latest verification

Previous baseline run (December 29, 2026 on `67f89c3`, recorded in [benchmarks.md](benchmarks.md)):
- Backend: 34 isolated tests, 4/4 normalization fixtures, `pip check` passed.
- Frontend: ESLint, both TypeScript checks, and production build passed.

December 30, 2026 check (documentation/skills branch, no code changes):
- Verified `git status --short --branch`, `git diff --check`, all 7 `.agents/skills/*/SKILL.md` frontmatter blocks, `GEMINI.md` import (`@./AGENTS.md`), and absence of `CLAUDE.md`.
- Re-ran backend and frontend checks to confirm no regressions; see final report for exact command outputs.

## Limitations, dependencies, and approvals

- Manual export remains the verified lab ingestion path while the offline connector awaits deployment review. SIEM-01’s actual listener, private route, TLS identity and trust chain, approved findings streams, indexer permissions, and unique sortable tie-breaker must be confirmed. The stateless cursor can miss late findings outside the configured overlap. No scheduler is installed.
- The live SQLite database has not been upgraded by the agent. Before the first upgraded startup, stop Sentinel and back up `backend/data`. Test database changes only against isolated SQLite files.
- Assets and the investigation index still use bulk reads. The alert keyset cursor is deterministic but does not freeze a snapshot. Shared access controls and production serving remain pending.
- Live Wazuh access, live tests, infrastructure changes, real-model evaluation, source-code refactors, commit, and push require separate approval.

## Recommended next steps

1. Review the prioritized engineering audit findings and approve the small, high-value code refactor batch (Quick Wins) on `refactor/engineering-quality`.
2. Decide whether to commit the documentation and `.agents/skills/` additions before starting approved code refactors.
3. Keep `docs/benchmarks.md` append-only and update `AGENTS.md` at the next completed milestone boundary.
4. Real local-model evaluation (synthetic matrix + rubric in [architecture.md](architecture.md#offline-evaluation)) and SIEM-01 live validation remain separate approval boundaries.
