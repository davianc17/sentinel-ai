# Sentinel AI coding-agent handoff

**Snapshot:** December 29, 2026 · `main` · `26164a6035fa66583b77be1755dfb406666c499c` · “Add Sentinel AI video demonstration”

Read [AGENTS.md](../AGENTS.md) for canonical instructions, architectural decisions, verified progress, and the roadmap. Use [benchmarks.md](benchmarks.md) for quantitative results and reproduction details. This handoff is a point-in-time account of what is in the worktree and what to do next.

## Milestone and implementation status

| Milestone | Status |
|---|---|
| 1. Repository audit | Complete |
| 2. Reliable manual telemetry ingestion | Implemented and verified locally in the uncommitted worktree. SQLite schema v1 preserves existing IDs and investigations. Manual Wazuh JSON import validates size and batch limits, preserves evidence and origin, and deduplicates within a source namespace. Alert browsing uses a keyset cursor and the dashboard uses aggregate queries. New Ollama inference is limited to synthetic findings and a loopback endpoint. |
| 3. Read-only Wazuh ingestion | Offline implementation complete. The opt-in Wazuh CLI has validated TLS/configuration, bounded read-only searches, source-scoped finding identity, SQLite v2 checkpointing, retries, and freshness. Mocked tests passed. Self-hosted SIEM-01 compatibility and live access remain unverified. See the [connector reference](wazuh-connector.md) and [deployment verification checklist](../AGENTS.md#self-hosted-wazuh-connector-verification). |
| 4. SOC investigation and AI quality | Pending. Existing single-alert review and saved history are usable. Analyst disposition, correlation, and evaluated grounding remain open. |
| 5. Shared deployment and release | Pending. The draft CI workflow exists, but hosted execution, clean dependency installs, and the shared deployment are unverified. The requested regression and CI hardening follow-up has not been implemented. |

## Git state and recently modified files

`main` was 0 ahead and 0 behind the local `origin/main` reference. No remote fetch was performed. There are no staged changes. Preserve all tracked edits and untracked files when changing agents or worktrees. The checked-out commit alone does not include Milestone 2, the tests, or this handoff.

| Git status | Files |
|---|---|
| Modified | `backend/app/{database,main,models,schemas}.py`, `backend/app/routers/alerts.py`, `backend/app/services/{analyzer,normalizer}.py` |
| Modified | `frontend/src/pages/{AlertInvestigation,Alerts,Dashboard,Settings}.tsx`, `frontend/src/services/api.ts`, `frontend/src/types/security.ts`, `frontend/src/utils/report.ts` |
| Modified | `README.md`, `docs/architecture.md` |
| Untracked | `backend/app/migrations.py`, `backend/app/routers/alert_queries.py`, `backend/test_ingestion.py`, `backend/benchmark_dashboard.py`, `backend/benchmark_ingestion.py`, `.github/workflows/ci.yml` |
| Untracked | `AGENTS.md`, `docs/benchmarks.md`, `CLAUDE.md`, `GEMINI.md`, and `docs/handoff.md` |
| Newest Milestone 3 edits | `backend/app/models.py`, `backend/app/migrations.py`, `backend/app/wazuh.py`, `backend/app/services/{wazuh_config,wazuh_transport,wazuh_ingestion}.py`, `backend/test_wazuh.py`, `docs/wazuh-connector.md`, and the project status documents |

Recheck from the repo root with `git rev-parse HEAD`, `git status --short --branch --untracked-files=all`, `git diff --stat`, and `git diff --check`. The status above excludes ignored environments, build outputs, and private data.

## Latest verification

Re-run each block from the repository root on Windows PowerShell. Latest run was December 29, 2026, using the installed backend virtual environment and frontend dependencies.

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -B -m unittest discover -v
.\.venv\Scripts\python.exe -B test_normalizer.py
.\.venv\Scripts\python.exe -B -m pip check
.\.venv\Scripts\python.exe -B -m app.wazuh --help
```

**Passed:** 21 isolated backend tests, including 12 offline Wazuh connector/configuration and migration cases, 4 synthetic normalization fixtures, dependency consistency, and connector CLI help. The HTTP suite passed outside the restricted Windows sandbox. In that sandbox, TestClient stalls during asyncio socket-pair setup before any request. Run the suite in a permitted test environment if this recurs. The expected forced-write-failure log is part of the rollback test. Both `CLAUDE.md` and `GEMINI.md` were checked for the exact `@./AGENTS.md` directive and the target exists.

```powershell
Set-Location frontend
npm.cmd run lint
node node_modules/typescript/bin/tsc --noEmit --incremental false -p tsconfig.app.json
node node_modules/typescript/bin/tsc --noEmit --incremental false -p tsconfig.node.json
npm.cmd run build
```

**Passed:** ESLint, both TypeScript checks, and the production build. Vite still warns that the main JavaScript chunk exceeds its size threshold. Starlette still warns about the TestClient transport deprecation. The handoff verification used installed dependencies and does not establish a clean install or hosted CI result.

## Session closeout

- All commands started for implementation and verification finished. No session-started development or test process remained. The remaining Node runtime belonged to Codex and was left running.
- Reviewed all 33 pending paths (16 modified, 17 untracked). No private data paths, dependency folders, or build artifacts were eligible for Git. `backend/.env`, `backend/data/sentinel.db`, and local dependency and build folders are ignored. The secret-pattern matches in the connector code and tests were environment-variable access and synthetic test literals. The checked-in synthetic samples and screenshots had no pending edits.
- The staged diff was empty and `git diff --check` passed. Git issued a working-copy line-ending notice for `README.md`. No tests or benchmarks were rerun for the documentation-only closeout. The prior implementation verification stands and [benchmarks.md](benchmarks.md) was left unchanged.
- Suggested commit subjects, pending approval:
  - `Implement reliable telemetry ingestion and offline Wazuh polling`
  - `Add regression CI and reproducible engineering benchmarks`
  - `Document project context and cross-agent handoff`

## Limitations, dependencies, and approvals

- Manual export remains the verified lab ingestion path while the offline connector awaits deployment review. SIEM-01’s actual listener, private route, TLS identity and trust chain, approved findings streams, indexer permissions, and unique sortable tie-breaker must be confirmed. The stateless cursor can miss late findings outside the configured overlap. No scheduler is installed.
- The live SQLite database has not been upgraded by the agent. Before the first upgraded startup, stop Sentinel and back up `backend/data`. Test database changes only against isolated SQLite files.
- Assets and the investigation index still use bulk reads. The alert keyset cursor is deterministic but does not freeze a snapshot. Shared access controls and production serving remain pending.
- GitHub Actions has not run remotely. Keep adjusted detection comparison-only. An attribution implementation or measurement was not found in the visible worktree or local commit history during the preceding regression review. Preserve any such artifact if the developer provides it, including its reported overhead.
- Live Wazuh access, live tests, infrastructure changes, and operational telemetry use require separate approval. Commit and push also require explicit approval.

## Recommended next steps

1. Read [AGENTS.md](../AGENTS.md), run the Git commands above, and confirm the uncommitted work is available in the session.
2. Stop before live work. Use the checklist in [AGENTS.md](../AGENTS.md) to confirm the approved settings from deployment documentation or sanitized mappings. Verify that the two sort fields order findings uniquely across rollover, and select an overlap based on expected detection delay. Keep the existing mock suite as the offline acceptance gate.
3. After separate approval, test one bounded read-only window against SIEM-01 in an isolated application database, replay it, and verify the stored origin, identity, checkpoint, and freshness without sending operational findings to AI. Record any differences between the mock contract and the live index. Leave the regression/CI hardening follow-up and subsequent milestones pending until authorized.
4. At the next milestone boundary, update `AGENTS.md` and this handoff with what changed, what was verified, and what remains. Append relevant measurements to [benchmarks.md](benchmarks.md), preserving earlier results and scripts. Refresh this handoff again before switching agents.
