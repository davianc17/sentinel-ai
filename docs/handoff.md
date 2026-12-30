# Sentinel AI coding-agent handoff

**Snapshot:** December 29, 2026 · `main` · Phase 4B/4C publication

Read [AGENTS.md](../AGENTS.md) for canonical instructions, architectural decisions, verified progress, and the roadmap. Use [benchmarks.md](benchmarks.md) for quantitative results and reproduction details. This handoff is a point-in-time account of what is in the worktree and what to do next.

## Milestone and implementation status

| Milestone | Status |
|---|---|
| 1. Repository audit | Complete |
| 2. Reliable manual telemetry ingestion | Implemented and verified locally. Manual Wazuh JSON import validates size and batch limits, preserves evidence and origin, and deduplicates within a source namespace. Alert browsing uses a keyset cursor and the dashboard uses aggregate queries. |
| 3. Read-only Wazuh ingestion | Offline implementation complete. The opt-in Wazuh CLI has validated TLS/configuration, bounded read-only searches, source-scoped finding identity, SQLite v2 checkpointing, retries, and freshness. Mocked tests passed. Self-hosted SIEM-01 compatibility and live access remain unverified. See the [connector reference](wazuh-connector.md) and [deployment verification checklist](../AGENTS.md#self-hosted-wazuh-connector-verification). |
| 4. SOC investigation and AI quality | Analyst review and Phase 4B/4C are verified offline. New investigations persist the evidence snapshot and version metadata. The UI and reports resolve observed values and display cited AI inferences. The synthetic mocked matrix is repeatable. Real-model evaluation and correlation remain open. |
| 5. Shared deployment and release | Pending. The repository defines CI jobs for both stacks. Clean installs and shared deployment were outside the local verification run. |

## Publication scope

The publication includes analyst review, SQLite migrations through schema v4,
evidence-linked assessments, snapshot storage and rendering, report export,
mocked evaluation, regression tests, and documentation. Its parent is
`1146ddc741ce3ea6a6654e30213a82ab61f13d00`. Resolve the checkout with
`git rev-parse HEAD` and compare its status with `git status --short --branch`.

## Latest verification

Re-run each block from the repository root on Windows PowerShell. Latest run was December 29, 2026, using the installed backend virtual environment and frontend dependencies.

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -B -m unittest discover -v
.\.venv\Scripts\python.exe -B test_normalizer.py
.\.venv\Scripts\python.exe -B -m pip check
```

**Passed:** 34 isolated backend tests, all 4 normalization fixtures, and
dependency consistency. The HTTP tests ran outside the restricted Windows
asyncio sandbox with mocked providers and temporary SQLite databases.

```powershell
Set-Location frontend
npm.cmd run lint
node node_modules/typescript/bin/tsc --noEmit --incremental false -p tsconfig.app.json
node node_modules/typescript/bin/tsc --noEmit --incremental false -p tsconfig.node.json
npm.cmd run build
```

**Passed:** ESLint, both TypeScript checks, and the production build. Vite still warns that the main JavaScript chunk exceeds its size threshold. Starlette still warns about the TestClient transport deprecation. The handoff verification used installed dependencies and does not establish a clean install or hosted CI result.

## Limitations, dependencies, and approvals

- Manual export remains the verified lab ingestion path while the offline connector awaits deployment review. SIEM-01’s actual listener, private route, TLS identity and trust chain, approved findings streams, indexer permissions, and unique sortable tie-breaker must be confirmed. The stateless cursor can miss late findings outside the configured overlap. No scheduler is installed.
- The live SQLite database has not been upgraded by the agent. Before the first upgraded startup, stop Sentinel and back up `backend/data`. Test database changes only against isolated SQLite files.
- Assets and the investigation index still use bulk reads. The alert keyset cursor is deterministic but does not freeze a snapshot. Shared access controls and production serving remain pending.
- Check the GitHub Actions run for the published commit. Keep adjusted detection comparison-only. Preserve any developer-supplied attribution measurements and their reported overhead.
- Live Wazuh access, live tests, infrastructure changes, and operational telemetry use require separate approval. Commit and push also require explicit approval.

## Recommended next steps

1. Read [AGENTS.md](../AGENTS.md) and confirm the current commit and working-tree status.
2. Use the synthetic matrix and the rubric in [architecture.md](architecture.md#offline-evaluation) when real local-model evaluation is approved. Record semantic support, uncertainty, prompt-injection outcomes, latency, and model identity separately from mocked results. Correlation is deferred.
3. SIEM-01 live validation remains a separate approval boundary. Confirm its mappings and scoped access through the [deployment checklist](../AGENTS.md#self-hosted-wazuh-connector-verification).
4. Update `AGENTS.md`, this handoff, and [benchmarks.md](benchmarks.md) with verified results at the next milestone boundary.
