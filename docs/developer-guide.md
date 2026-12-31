# Sentinel AI — Developer Guide

This guide explains how Sentinel AI actually works today (based on commit `67f89c3`) so you can understand, maintain, and safely extend the codebase before adding new features. It complements [architecture.md](architecture.md) (design overview), [wazuh-connector.md](wazuh-connector.md) (CLI reference), and [benchmarks.md](benchmarks.md) (measured results).

---

## 1. System Architecture

Sentinel AI is a local-first Security Operations Center (SOC) web application with a Python/FastAPI backend, a SQLite database, a React/TypeScript frontend, and two ways to bring in Wazuh findings: a **manual JSON upload** (verified end to end) and an **opt-in read-only Wazuh indexer CLI** (verified offline with mocked responses).

```mermaid
flowchart TD
    subgraph Sources["Telemetry Sources"]
        JSON["Manual Wazuh JSON Export"]
        WAZUH["Wazuh Indexer HTTPS (Pending Live Check)"]
    end

    subgraph Backend["FastAPI Backend (backend/app/)"]
        API_ALERTS["routers/alerts.py\n(/api/alerts/*)"]
        API_QUERY["routers/alert_queries.py\n(/api/alert-page, /api/dashboard)"]
        API_INV["routers/investigations.py\n(/api/investigations)"]
        NORM["services/normalizer.py\n(normalize_alert)"]
        ANALYZER["services/analyzer.py\n(project_evidence, validate_structured_analysis)"]
        CLI["app/wazuh.py CLI\n(wazuh_config, wazuh_transport, wazuh_ingestion)"]
        MIG["migrations.py\n(schema v0 -> v5)"]
    end

    subgraph Storage["Local Persistence"]
        DB[("SQLite\nbackend/data/sentinel.db")]
    end

    subgraph AI["Local AI"]
        OLLAMA["Loopback Ollama\nPOST /api/generate"]
    end

    subgraph Frontend["React + TypeScript SPA (frontend/src/)"]
        UI["Pages: Dashboard, Alerts,\nAlertInvestigation, Investigations,\nAssets, Settings"]
        CLIENT["services/api.ts"]
        REPORT["utils/report.ts\n(Markdown export)"]
    end

    JSON -->|"POST /api/alerts/import"| API_ALERTS
    API_ALERTS --> NORM
    NORM --> DB
    WAZUH -.->|"One-shot poll (mocked in tests)"| CLI
    CLI --> NORM
    CLI --> DB
    MIG --> DB

    UI --> CLIENT
    CLIENT --> API_ALERTS
    CLIENT --> API_QUERY
    CLIENT --> API_INV
    API_QUERY --> DB
    API_INV --> DB
    API_ALERTS -->|"synthetic origin only"| ANALYZER
    ANALYZER <-->|"Loopback IP, no tools"| OLLAMA
    ANALYZER --> DB
    UI --> REPORT
```

**Why this shape?** Separating HTTP routers from service modules keeps business logic testable without a web server. Keeping SQLite local avoids extra infrastructure while you learn data modeling, migrations, transactions, and API design.

---

## 2. Annotated Repository Structure

```text
sentinel-ai/
├── AGENTS.md                        # Canonical instructions, decisions, and roadmap
├── GEMINI.md                        # Imports @./AGENTS.md for Gemini CLI
├── README.md                        # Project overview and quickstart
├── .github/workflows/ci.yml         # Backend (Python 3.12) & frontend (Node 26) CI
├── .agents/skills/                  # Reusable cross-agent skills (SKILL.md format)
├── samples/example-alerts.json      # 4 synthetic Wazuh findings for demos/tests
├── docs/
│   ├── architecture.md              # Assessment design & offline eval rubric
│   ├── benchmarks.md                # Append-only reproduced performance results
│   ├── developer-guide.md           # This guide
│   ├── handoff.md                   # Current branch/verification snapshot
│   └── wazuh-connector.md           # Opt-in read-only indexer CLI reference
├── backend/
│   ├── requirements.txt             # Pinned Python packages
│   ├── .env.example                 # Local Ollama configuration template
│   ├── app/
│   │   ├── config.py                # Typed runtime settings & sanitized logging setup
│   │   ├── main.py                  # FastAPI app, lifespan migration, health routes
│   │   ├── database.py              # SQLite engine, foreign keys PRAGMA, get_db()
│   │   ├── models.py                # SQLAlchemy ORM tables (Alert, Investigation, WazuhCheckpoint)
│   │   ├── schemas.py               # Pydantic v2 request/response contracts
│   │   ├── migrations.py            # Transactional PRAGMA user_version migrations (v0..v5)
│   │   ├── wazuh.py                 # One-shot CLI entry point (poll / status)
│   │   ├── routers/
│   │   │   ├── alerts.py            # Alert list, import, detail, review, analyze, history
│   │   │   ├── alert_queries.py     # Keyset alert/investigation pages, assets, dashboard
│   │   │   └── investigations.py    # Legacy global investigation history list
│   │   └── services/
│   │       ├── normalizer.py        # Timestamp/severity normalization & field mapping
│   │       ├── analyzer.py          # Evidence projection, Ollama call, citation validator
│   │       ├── security_knowledge.py# Currently unused deterministic context helpers
│   │       ├── wazuh_config.py      # Strict Pydantic config for a Wazuh feed
│   │       ├── wazuh_transport.py   # Verified-TLS HTTPS client with retries & byte caps
│   │       └── wazuh_ingestion.py   # Checkpointed page loop & atomic SQLite writes
│   ├── benchmark_dashboard.py       # Legacy vs aggregate dashboard SQL benchmark
│   ├── benchmark_ingestion.py       # In-process API latency & race-condition benchmark
│   └── test_*.py                    # Offline unit, API, migration, connector, and AI tests
└── frontend/
    ├── package.json                 # React 19, TypeScript 6, Vite 8, Tailwind 4, Recharts
    ├── vite.config.ts               # Dev proxy forwarding /api and /health to :8000
    ├── tests/
    │   └── report.test.ts           # Node built-in test runner checks for report escaping
    └── src/
        ├── App.tsx                  # Client-side routes (React Router)
        ├── services/api.ts          # Single fetch wrapper matching backend endpoints
        ├── types/security.ts        # TypeScript interfaces mirroring backend schemas
        ├── utils/report.ts          # Client-side Markdown report builder + escaping
        ├── components/
        │   ├── layout/AppLayout.tsx # Fixed sidebar + header + <Outlet />
        │   ├── layout/Sidebar.tsx   # Navigation links and static engine summary
        │   ├── alerts/SeverityBadge.tsx
        │   └── investigations/AnalysisPanel.tsx # Renders schema v2 & legacy analyses
        └── pages/
            ├── Dashboard.tsx        # Aggregate counts, bar chart, recent 5 findings
            ├── Alerts.tsx           # Server-filtered, cursor-paginated alert table
            ├── AlertInvestigation.tsx # Evidence view, analyst review form, AI run, export
            ├── Investigations.tsx   # Cross-alert investigation history (client-filtered)
            ├── Assets.tsx           # Endpoint summary inferred from all alerts
            └── Settings.tsx         # Health checks and manual JSON upload UI
```

---

## 3. Application Startup and Component Responsibilities

### Backend Startup

When you run `uvicorn app.main:app --host 127.0.0.1 --reload`:

1. `backend/app/database.py` builds the SQLite URL pointing to `backend/data/sentinel.db` and registers a SQLAlchemy `connect` listener that runs `PRAGMA foreign_keys = ON` on **every** connection. (SQLite disables foreign key enforcement by default!)
2. `backend/app/services/analyzer.py` calls `load_dotenv(...)` at import time to read `backend/.env` for `AI_PROVIDER`, `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, and `OLLAMA_TIMEOUT`.
3. `lifespan()` in `backend/app/main.py` ensures `backend/data/` exists and calls `migrate(engine)` from `backend/app/migrations.py`.
4. `migrate()` checks `PRAGMA user_version` inside a `BEGIN IMMEDIATE` transaction. It upgrades schema v0 → v1 → v2 → v3 → v4 → v5 while preserving alert IDs, raw evidence, analyst reviews, and investigation history. If anything fails, it rolls back the entire transaction so the old database stays intact.
5. FastAPI registers three routers (`alerts_router`, `investigations_router`, `alert_queries_router`) and exposes `/`, `/health`, and `/health/ai`.

### Frontend Startup

1. `frontend/src/main.tsx` mounts `<App />` inside React `StrictMode`.
2. `frontend/src/App.tsx` defines routes under `AppLayout`: `/`, `/alerts`, `/alerts/:id`, `/investigations`, `/assets`, and `/settings`.
3. In development, `frontend/vite.config.ts` proxies `/api` and `/health` from `http://localhost:5173` to `http://127.0.0.1:8000`, so the frontend makes same-origin requests and avoids CORS complexity.

---

## 4. End-to-End Walkthrough: Life of a Wazuh Finding

Follow a single synthetic finding from `samples/example-alerts.json` through the entire system:

1. **Upload (Frontend → Backend)**
   - On `Settings.tsx`, you pick **Synthetic or demo**, enter a `source_key` (e.g., `sentinel-demo`), and select a `.json` file.
   - `Settings.tsx` strips an optional UTF-8 BOM, checks the 10 MB per-file limit, parses JSON, wraps a single object in an array, validates the `source_key` regex, and calls `api.importAlerts(documents, origin, sourceKey)`.
   - `POST /api/alerts/import?origin=synthetic&source_key=sentinel-demo` invokes the dependency `read_import_batch()` in `backend/app/routers/alerts.py`.

2. **Streaming Validation (`read_import_batch`)**
   - Rejects non-`application/json` content types (`415`), invalid/oversized `Content-Length` (`400`/`413`), and counts **actual streamed bytes** against `MAX_IMPORT_BYTES` (10 MiB) so spoofed headers cannot exhaust memory.
   - Parses JSON with `parse_constant` and `parse_float` hooks that reject `NaN`, `Infinity`, and huge exponents (`422`), then enforces `1 <= len(documents) <= 500`.

3. **Normalization (`services/normalizer.py`)**
   - `normalize_alert()` verifies UTF-8 serializability across the entire object (including raw fields), unwraps `_source` if the input is an OpenSearch/Wazuh search hit, and requires non-empty `@timestamp`, `wazuh.rule.title`, and `wazuh.agent.name`.
   - `normalize_timestamp()` requires a timezone offset and converts to UTC ISO-8601 with microsecond precision ending in `Z`.
   - `normalize_severity()` maps numeric Wazuh rule levels (`0–15`) into named bands (`informational`, `low`, `medium`, `high`, `critical`) while preserving `original_severity`.
   - `event_id` is taken from `wazuh.event.id`, then `_id`, or else a SHA-256 hash of the sorted source JSON.
   - Invalid documents are recorded per item in `errors` without failing valid documents in the same batch.

4. **Transactional Persistence (`routers/alerts.py` + SQLite)**
   - Each valid normalized dict is inserted using SQLite's `INSERT ... ON CONFLICT DO NOTHING` on the composite unique constraint `(origin, source_key, event_id)`.
   - `rowcount == 1` increments `imported`; `0` increments `duplicates`.
   - All inserts share one transaction. If SQLite raises `SQLAlchemyError`, `db.rollback()` reverts the entire batch and returns `503`.

5. **Triage & Browsing (`routers/alert_queries.py` + `Alerts.tsx`)**
   - `Dashboard.tsx` calls `GET /api/dashboard`, which uses SQLite `GROUP BY`, `COUNT(DISTINCT ...)`, and a `LIMIT 5` query with `defer(Alert.raw_data)` and `defer(Alert.raw_document)` (4 SELECTs total regardless of table size).
   - `Alerts.tsx` calls `GET /api/alert-page` with filters and an `AbortController` signal. Pagination uses a **keyset cursor** `(normalized_timestamp, id) < anchor`, avoiding slow SQL `OFFSET` scans.

6. **AI Assessment (`routers/alerts.py` → `services/analyzer.py`)**
   - Clicking **Run AI Analysis** on `AlertInvestigation.tsx` sends `POST /api/alerts/{id}/analyze`.
   - The router refuses any alert where `alert.origin != "synthetic"` (`403`).
   - `analyze_alert()` validates `OLLAMA_BASE_URL` is a literal loopback IP, rejects `:cloud`/`-cloud` model tags, and calls `project_evidence(alert)` to build up to 12 allowlisted fields (`e01`..`e12`), capped per field and at 8 KiB total. Raw records, analyst notes, and disposition are **never** sent to the model.
   - It sends the evidence as the `prompt` (untrusted data), `SYSTEM_PROMPT` as `system`, and `StructuredAlertAnalysis.model_json_schema()` as `format` to `POST /api/generate` with `trust_env=False`, `follow_redirects=False`, a deadline (`asyncio.timeout`), and a 128 KiB streaming response cap.
   - `validate_structured_analysis()` verifies the JSON schema, ensures every ID in `observed_facts`, `inferred_conclusions`, and `hypotheses` exists in the snapshot with no duplicates per claim, and checks consistency between `insufficient_evidence`, `assessment`, and `uncertainties`.
   - Only after validation passes is an `Investigation` row saved containing both the assessment and the exact `evidence_snapshot` plus version metadata.

7. **Analyst Review (`PATCH /api/alerts/{id}/review`)**
   - On `AlertInvestigation.tsx`, the analyst chooses an allowlisted disposition (`unreviewed`, `benign`, `suspicious`, `confirmed`, `inconclusive`) and notes (up to 10,000 chars).
   - Saving updates `Alert.disposition`, `Alert.analyst_notes`, and sets `Alert.status = "reviewed"`. Analyst review stays separate from AI output.

8. **Report Export (`frontend/src/utils/report.ts`)**
   - Clicking **Export Incident Report** runs `downloadIncidentReport(alert, selected)` purely in the browser via the pure helper `formatIncidentReport()`.
   - For schema v2 investigations, it resolves `observed_facts` IDs back to the persisted `evidence_snapshot` values, includes the saved analyst `status`, `disposition`, and `analyst_notes`, escapes Markdown control characters via `escapeMarkdownText()`, creates a UTF-8 `Blob`, and triggers a download.

---

## 5. Important Files, Classes, and Functions

| File | Key Symbol | Role |
|---|---|---|
| `backend/app/models.py` | `Alert`, `Investigation`, `WazuhCheckpoint` | ORM table definitions, indexes, and unique constraints |
| `backend/app/schemas.py` | `StructuredAlertAnalysis`, `EvidenceItem`, `AlertReviewUpdate` | Strict Pydantic v2 contracts and field limits |
| `backend/app/migrations.py` | `migrate()`, `SCHEMA_VERSION` | Transactional SQLite schema upgrades (currently v5) |
| `backend/app/routers/alerts.py` | `read_import_batch()`, `import_alerts()`, `run_analysis()`, `update_review()` | Bounded ingestion, AI orchestration, and review writes |
| `backend/app/routers/alert_queries.py` | `alert_page()`, `dashboard()`, `alert_list_query` | Keyset pagination and deferred-blob aggregates |
| `backend/app/services/normalizer.py` | `normalize_alert()`, `normalize_timestamp()`, `normalize_severity()` | Pure normalization helpers |
| `backend/app/services/analyzer.py` | `project_evidence()`, `validate_structured_analysis()`, `analyze_alert()` | Evidence allowlist, loopback Ollama client, citation checks |
| `backend/app/services/wazuh_config.py` | `WazuhConfig` | Frozen Pydantic config rejecting insecure URLs/targets |
| `backend/app/services/wazuh_transport.py` | `WazuhSearch`, `WazuhError` | Verified-TLS HTTP client with retries and `Retry-After` cap |
| `backend/app/services/wazuh_ingestion.py` | `poll()`, `source_status()`, `normalize_finding()` | Checkpointed page ingestion with optimistic revision check |
| `frontend/src/services/api.ts` | `api`, `request<T>()` | Typed fetch wrapper with `AbortSignal` support |
| `frontend/src/components/investigations/AnalysisPanel.tsx` | `AnalysisPanel` | Renders schema v2 snapshots and legacy analyses |
| `frontend/src/utils/report.ts` | `formatIncidentReport()`, `escapeMarkdownText()`, `downloadIncidentReport()` | Escaped Markdown report generator including saved analyst review |

---

## 6. Database Relationships and API Interactions

```mermaid
erDiagram
    ALERTS {
        int id PK
        string event_id "UK (origin, source_key, event_id)"
        string origin "UK (synthetic|operational|unknown)"
        string source_key "UK"
        string normalized_timestamp "IX timeline"
        string original_timestamp
        string agent_name "IX agent_name"
        string severity
        string status
        string disposition
        text analyst_notes
        json raw_data
        json raw_document
    }

    INVESTIGATIONS {
        int id PK
        int alert_id FK "-> alerts.id"
        string provider
        string model
        float duration_seconds
        json analysis
        json evidence_snapshot "nullable (schema v4)"
        string assessment_schema_version
        string prompt_version
        string evidence_projection_version
        string analysis_timestamp
        datetime created_at
    }

    WAZUH_CHECKPOINTS {
        string source_key PK
        string query_identity
        int revision "optimistic lock"
        string completed_until
        string window_start
        string window_end
        json cursor
        string last_success_at
        string newest_finding_at
    }

    ALERTS ||--o{ INVESTIGATIONS : "has history of"
```

### API Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/` | Basic app identity JSON |
| `GET` | `/health` | Verifies SQLite responds to `SELECT 1` |
| `GET` | `/health/ai` | Checks loopback Ollama `/api/tags` for configured model |
| `GET` | `/api/dashboard` | Severity/origin counts, asset & investigated totals, 5 recent alerts |
| `GET` | `/api/alert-page` | Filtered keyset-paginated alert list (`limit`, `cursor`, `search`, `severity`, `agent_name`, `origin`) |
| `GET` | `/api/alert-agents` | Distinct `agent_name` list for filter dropdown |
| `GET` | `/api/assets` | SQLite-aggregated asset inventory with latest finding per host |
| `GET` | `/api/investigations-page` | Keyset-paginated investigation summaries with SQL search and aggregate stats |
| `GET` | `/api/alerts` | Legacy unpaginated alert list (preserved for backward compatibility) |
| `POST` | `/api/alerts/import` | Bounded JSON batch import (`origin`, `source_key` query params) |
| `GET` | `/api/alerts/{alert_id}` | Full alert detail including `raw_data` and `raw_document` |
| `PATCH` | `/api/alerts/{alert_id}/review` | Save analyst `disposition` and `analyst_notes`, set `status="reviewed"` |
| `POST` | `/api/alerts/{alert_id}/analyze` | Run loopback Ollama assessment (synthetic origin only) |
| `GET` | `/api/alerts/{alert_id}/investigations` | Investigation history for one alert (newest first) |
| `GET` | `/api/investigations` | Legacy unpaginated investigations across all alerts (preserved for compatibility) |

---

## 7. Key Design Decisions and Tradeoffs

| Decision | Why It Was Chosen | Tradeoff |
|---|---|---|
| **SQLite + `PRAGMA user_version`** | Zero external server; simple local backup (`backend/data/sentinel.db`); explicit atomic migrations. | Single-writer concurrency; no multi-node scaling; manual migration code instead of Alembic. |
| **Source-scoped uniqueness `(origin, source_key, event_id)`** | Prevents synthetic demo data from colliding with operational findings or another feed sharing an event ID. | Relies on the operator reusing the same `source_key` for repeated exports from the same feed. |
| **Keyset pagination instead of `OFFSET`** | Keeps page lookups fast as the table grows and avoids duplicate/skipped rows during simple forward paging. | Cannot jump directly to "page 7"; does not freeze a snapshot if new alerts are inserted mid-scroll. |
| **Evidence IDs (`observed_facts`) instead of free-text** | Stops the LLM from subtly rewriting timestamps, IPs, or usernames in the "observed facts" section. | Valid citations still do not guarantee an *inference* is logically sound—human review is mandatory. |
| **Loopback-only, synthetic-only AI gate** | Limits data exposure while there is no auth, privacy scrubbing, or real-model evaluation yet. | Analysts cannot run AI assistance on operational findings until those controls are approved and built. |
| **Stateless `search_after` + overlap in Wazuh CLI** | Avoids holding server-side OpenSearch PIT state/permissions and makes crashes safely replayable. | Late-arriving findings older than `overlap_seconds` can be missed. |
| **Client-side Markdown report export** | Simple, zero server temp files, immediate download, testable pure formatter. | Relies on the analyst to review and sanitize exported files before external sharing. |

---

## 8. Error Handling and Failure Scenarios

- **Malformed import JSON / oversized batch:** Returns `415`, `400`, `413`, or `422` without touching SQLite. Individual invalid findings inside a valid batch appear in `errors[]` while valid siblings still commit.
- **SQLite write error during import, analyst review, investigation save, or Wazuh poll:** Rolls back the transaction and logs only the sanitized exception class name (never SQL parameters, notes, or raw telemetry). Import and review return `503`; failed investigation persistence returns `500`; Wazuh polling leaves the checkpoint unchanged so the next run replays cleanly.
- **Stale concurrent Wazuh poller:** `WazuhCheckpoint.revision` acts as an optimistic lock; if another run updates the row mid-page, `rowcount != 1` aborts before committing alerts.
- **Ollama timeout / unavailable / bad JSON / fabricated citation:** Returns `504`, `503`, or `502` with generic error detail (never leaking provider response bodies) and saves nothing to `investigations`.
- **Non-synthetic alert sent to `/analyze`:** Blocked with `403` before `analyze_alert()` runs.
- **Invalid schema version:** If `PRAGMA user_version > SCHEMA_VERSION`, startup fails closed instead of downgrading or corrupting a newer database.

---

## 9. Testing and Evaluation Methodology

**Important distinction:** All automated tests in this repository run **offline** with isolated temporary SQLite databases and mocked HTTP transports (`httpx.MockTransport`). Passing them proves deterministic code behavior—it does **not** verify live SIEM-01 connectivity, TLS certificates, real LLM reasoning quality, or prompt-injection resistance.

### Backend (from `backend/`)

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -v
.\.venv\Scripts\python.exe -B test_normalizer.py
.\.venv\Scripts\python.exe -B -m pip check
```

What each file tests:
- `test_normalizer.py` — 4 synthetic fixtures from `samples/example-alerts.json`.
- `test_ingestion.py` — Migrations (upgrade & rollback), source-scoped deduplication, concurrent duplicate races, streaming byte limits, keyset pagination, dashboard counts, analyst review validation, and loopback/synthetic gates.
- `test_wazuh.py` — Config validation, TLS flags, cursor resume across index rollover, overlap replay, freshness states, partial/malformed page rejection, retry backoff, optimistic checkpoint locking, and v1 migration.
- `test_ai_evaluation.py` & `test_ai_investigations.py` — 7-scenario mocked matrix, fabricated/duplicate citation rejection, forged free-text observation rejection, timeout handling, snapshot immutability after alert edits, and legacy investigation reads.

### Frontend (from `frontend/`)

```powershell
npm.cmd run lint
node node_modules/typescript/bin/tsc --noEmit --incremental false -p tsconfig.app.json
node node_modules/typescript/bin/tsc --noEmit --incremental false -p tsconfig.node.json
node --test tests/report.test.ts
npm.cmd run build
```

Note: `frontend/tests/report.test.ts` uses Node 26's built-in test runner and type stripping with zero added dependencies. Component/DOM tests are not yet configured.

### Benchmarks

`benchmark_dashboard.py` and `benchmark_ingestion.py` measure synthetic workloads in memory and on temporary SQLite files. See [benchmarks.md](benchmarks.md) for historical vs. reproduced results and methodology limits.

---

## 10. Suggested Source-Code Reading Order

If you are reading the codebase for the first time, follow this path (~60–90 minutes):

1. `samples/example-alerts.json` — See the exact input shape.
2. `backend/app/database.py` and `backend/app/models.py` — Understand the three tables and constraints.
3. `backend/app/schemas.py` — Compare ORM tables against API contracts.
4. `backend/app/services/normalizer.py` — Read pure data transformation logic first.
5. `backend/app/migrations.py` — Learn how schema changes preserve existing data.
6. `backend/app/routers/alerts.py` and `backend/app/routers/alert_queries.py` — Trace request handling, transactions, and keyset queries.
7. `backend/app/services/analyzer.py` — See how untrusted evidence is bounded, sent to Ollama, and citation-checked.
8. `backend/app/services/wazuh_config.py`, `wazuh_transport.py`, and `wazuh_ingestion.py` — Study defensive HTTP client and checkpoint patterns.
9. `frontend/src/types/security.ts` and `frontend/src/services/api.ts` — See how the UI mirrors backend contracts.
10. `frontend/src/pages/Alerts.tsx` and `frontend/src/pages/AlertInvestigation.tsx` — Follow React state, `AbortController`, and review/analysis flows.
11. `frontend/src/components/investigations/AnalysisPanel.tsx` and `frontend/src/utils/report.ts` — See how evidence IDs are resolved for humans.
12. `backend/test_ingestion.py` and `backend/test_ai_evaluation.py` — Learn how the system tests its own invariants.

---

## 11. Five Progressive Practice Exercises

Each exercise is scoped so you can build it independently on a separate Git branch and verify it with the existing test suite.

1. **Exercise 1 (Beginner) — Share severity color constants** *(Original report-review exercise completed on `refactor/engineering-quality`)*
   - *Goal:* Extract a single severity color map shared by `Dashboard.tsx` and `SeverityBadge.tsx` so badge styling and chart colors stay consistent.
   - *Learn:* Eliminating duplicated constants and verifying TypeScript/Vite builds.

2. **Exercise 2 (Beginner/Intermediate) — Add a `status` filter to alert browsing** *(Original `agent_name` width and mojibake exercise completed on `refactor/engineering-quality`)*
   - *Goal:* Add an optional `status` filter (`new` / `reviewed`) to `GET /api/alert-page`, `frontend/src/services/api.ts`, and `Alerts.tsx`, plus a focused backend test.
   - *Learn:* Query-parameter validation and keeping backend/frontend filters in sync.

3. **Exercise 3 (Intermediate) — Add a React error boundary & invalid-ID test**
   - *Goal:* Add a lightweight error boundary around `<Outlet />` in `AppLayout.tsx` so unexpected render errors show a clean recovery message instead of a blank screen.
   - *Learn:* React error boundaries and graceful UI failure states.

4. **Exercise 4 (Intermediate/Advanced) — Add a React error boundary & code-split Recharts**
   - *Goal:* Add a lightweight error boundary around `<Outlet />` in `AppLayout.tsx`, and lazy-load `Dashboard.tsx` via `React.lazy` to reduce the main Vite bundle below 500 kB.
   - *Learn:* React error boundaries, dynamic `import()`, and measuring bundle size changes before/after in `docs/benchmarks.md`.

5. **Exercise 5 (Advanced) — Pin GitHub Actions & add separate direct requirements**
   - *Goal:* Split direct Python dependencies (`requirements.in`) from locked versions (`requirements.txt`), and pin GitHub Actions in `.github/workflows/ci.yml` to verified commit SHAs.
   - *Learn:* Supply-chain hygiene, reproducible installs, and least-privilege CI workflows.
