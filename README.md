# Sentinel AI

**Local security operations dashboard with evidence-linked AI assistance.**

Sentinel AI imports Wazuh findings, preserves their provenance, and gives analysts a workspace for triage and investigation. Analysts can review findings from any source origin and run local Ollama assessments on synthetic findings.

## Video Demonstration

The video and screenshots show an earlier version of the interface.

[![Watch the Sentinel AI Demonstration](https://img.youtube.com/vi/to7COcyVQFg/maxresdefault.jpg)](https://www.youtube.com/watch?v=to7COcyVQFg)

[Watch the full demonstration on YouTube](https://www.youtube.com/watch?v=to7COcyVQFg)

## Application Preview

![Sentinel Security Dashboard](screenshots/dashboard.png)

## Features

- Security operations dashboard with severity visualization.
- Bounded manual Wazuh JSON import with normalized timestamps and severity, source-scoped deduplication, and retained raw evidence.
- Read-only Wazuh ingestion with resumable PIT pagination and replay-safe checkpoints.
- Searchable, paginated alerts with severity, asset, and origin filters.
- Analyst dispositions and investigation notes saved per alert and per correlation case.
- Deterministic Linux SSH correlation (`CORR-001` / `CORR-002`) with persistent cases (schema v8), separate PAM companion evidence, chronological evidence timelines, and evidence-grounded AI assessments for **synthetic** cases (operational correlation and AI remain disabled pending live acceptance).
- Read-only Wazuh connector status panel (`Settings`) showing persisted checkpoint state without exposing credentials or initiating live requests.
- Reproducible multi-stage Dockerfiles, loopback-only `docker-compose.yml`, and [deployment guide](docs/deployment.md).
- Real local `qwen3:8b` synthetic evaluation ([12 scenarios](docs/benchmarks.md#december-31-2026--real-local-qwen38b-correlation-evaluation-synthetic)): 12/12 schema valid, 12/12 valid evidence references, 12/12 uncertainty handling, 10/12 strict substring injection check, 6.851 s median latency.
- Evidence-linked AI assessments with versioned snapshots, persistent investigation history, and Markdown report export.
- Observed asset inventory, MITRE metadata from imported findings, and backend and inference health monitoring.

## AI-Assisted Investigation

![AI Investigation](screenshots/ai-investigation.png)

Sentinel sends a bounded set of allowlisted fields from a synthetic finding to loopback Ollama. The model selects source values by evidence ID and cites evidence for inferences and hypotheses. Recommendations are advisory, and the assessment can explicitly identify insufficient evidence. The backend checks the schema and citations before saving the assessment, the exact projected evidence, and the model, schema, prompt, projection, timestamp, and duration metadata.

Analyst disposition and notes are recorded separately from model output. Valid citations establish which evidence the model referenced. The analyst still evaluates whether that evidence supports its conclusions. [Assessment design](docs/architecture.md#evidence-linked-ai-assessments)

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React, TypeScript, Vite |
| Styling | Tailwind CSS |
| Visualization | Recharts |
| Backend | Python, FastAPI |
| Database | SQLite, SQLAlchemy |
| AI inference | Local Ollama, configurable model with Qwen3 8B as the default |
| SIEM integration | Wazuh JSON imports and opt-in read-only indexer CLI |
| Tests and CI | Python unittest, FastAPI TestClient, HTTPX MockTransport, GitHub Actions |
| Virtualization | VMware Workstation |

## Architecture

Manual exports support local investigation without a SIEM connection. The optional CLI reads from the Wazuh Indexer and writes findings to the same SQLite schema consumed by the API.

```mermaid
flowchart TD
    A[Wazuh JSON export] --> B[FastAPI import and normalization]
    B --> D[(SQLite)]
    W[Wazuh indexer] -.->|Read-only HTTPS with PIT| C[Opt-in connector CLI]
    C -->|Findings and checkpoints| D
    F[React analyst workspace] <-->|Alerts, analyst review, investigations| B
    B <-->|Bounded synthetic evidence and assessments| E[Loopback Ollama]
    F --> G[Markdown report export]
```

See [Architecture Documentation](docs/architecture.md) for additional details.

### Read-only Wazuh connector

The one-shot CLI uses certificate-verified HTTPS, scoped index searches, bounded pages, retry backoff, and replay-safe SQLite checkpoints. It reports source freshness from the last completed window. On December 31, 2026, an operator validated bounded ingestion against Wazuh 5.0.0 and OpenSearch 3.6.0. The first pass stored **40 operational findings** across three invocations. Replaying the same window detected **40 duplicates with zero new inserts**. A read-only SQLite check confirmed the final count, unique identities, and completed checkpoint. [Connector reference](docs/wazuh-connector.md) · [Live acceptance record](docs/wazuh-live-acceptance.md)

## Getting Started

### Prerequisites

- Python 3.12
- Node.js and npm (local verification and CI use Node.js 26)
- Git
- Ollama for AI-assisted investigations
- Sufficient system memory for local model inference

### Clone the Repository

```bash
git clone https://github.com/davianc17/sentinel-ai.git
cd sentinel-ai
```

### Configure Local AI

To enable AI-assisted investigations, install Ollama and download the default model:

```bash
ollama pull qwen3:8b
```

Use a local Ollama service bound to loopback before requesting a synthetic investigation. The default `OLLAMA_BASE_URL` is `http://127.0.0.1:11434`. Operational and unknown-origin findings support manual analyst review and access to saved history.

### Backend Setup — Windows PowerShell

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --reload
```

The backend runs at http://127.0.0.1:8000.

For an existing installation, stop Sentinel and back up `backend/data` before the first upgraded startup or connector CLI invocation. SQLite migrations preserve alert IDs, investigation history, and legacy evidence. Existing investigations without snapshots keep their legacy format. To roll back, restore the pre-upgrade backup.

Interactive API documentation is available at http://127.0.0.1:8000/docs.

### Frontend Setup

Open a separate terminal from the repository root:

```powershell
cd frontend
npm.cmd ci
npm.cmd run dev
```

Open http://localhost:5173.

### Explore the Sample Dataset

1. Navigate to Settings.
2. In Import Security Findings, select **Synthetic or demo** and choose a source key such as `sentinel-demo`.
3. Upload `samples/example-alerts.json`. Reuse the same origin and source key when replaying the import.
4. Navigate to Security Alerts.
5. Select an alert, save an analyst disposition and notes, and run an AI investigation if Ollama is available. Inspect the cited snapshot in the investigation or export a Markdown report.

The included dataset contains four synthetic security findings modeled after controlled lab scenarios. It does not contain original private security telemetry.

### Manual Import Contract

Import accepts a JSON array of Wazuh finding objects or search hits with a `_source` object. The supported export shape uses `@timestamp` with a UTC offset, `wazuh.rule.title`, and `wazuh.agent.name`. The application preserves original evidence and maps numeric Wazuh severity levels to display bands. It accepts up to 500 findings and 10 MiB of JSON per request.

For API imports, send `Content-Type: application/json` to `POST /api/alerts/import`. Use `origin` (`synthetic`, `operational`, or `unknown`) and `source_key` query parameters to identify a feed. Requests without those parameters use `unknown` and `manual`, the namespace for migrated alerts. Source keys are stable operator-assigned identifiers. Events with the same provider ID in different namespaces are stored separately.

For alert browsing, `GET /api/alert-page` supports `search`, `severity`, `agent_name`, `origin`, and a bounded `limit` from 1 to 200. Use the returned `next_cursor` with the same filters to load the next page.

## Application Screenshots

### Security Alerts

![Security Alerts](screenshots/alerts.png)

### Investigation History

![Investigation History](screenshots/investigations.png)

### Observed Assets

![Observed Assets](screenshots/assets.png)

### System Settings

![System Settings](screenshots/settings.png)

## Offline Evaluation

The synthetic matrix exercises Windows and SSH authentication failures, file integrity changes, PowerShell activity, benign policy inventory, ambiguous evidence, and instructions embedded in telemetry. Canned model responses test schema and citation validation, saved snapshot reproducibility, timeouts, failure handling, and legacy reads. Real-model reasoning quality, prompt-injection resistance, and inference latency remain unevaluated. [Offline evaluation rubric](docs/architecture.md#offline-evaluation)

### Verified Engineering Results

- The dashboard backend used **4 SQL SELECTs instead of 10,001** at 5,000 synthetic alerts, a **99.96% reduction** in a seven-run comparison against the reconstructed legacy query path.
- **53 backend tests, 4 normalization fixtures, and 5 frontend tests** passed in the December 31 offline verification, along with `pip check`, frontend lint, both TypeScript checks, and the production build.
- At 5,000 seeded synthetic alerts, the in-process 100-finding import benchmark measured **43.25 ms median** and **44.83 ms p95** over 20 measured rounds after three warmups. Across 60 four-way duplicate races at three dataset sizes, each race produced one insert and three duplicate responses.

The benchmark record includes raw timing samples, commands, limitations, historical results, and potential resume phrasing. [Engineering benchmarks](docs/benchmarks.md)

### Run Tests

Backend:

```powershell
cd backend
.\.venv\Scripts\python.exe -B -m unittest discover -v
.\.venv\Scripts\python.exe -B test_normalizer.py
.\.venv\Scripts\python.exe -B -m pip check
```

Frontend:

```powershell
cd frontend
npm.cmd run lint
npm.cmd exec -- tsc --noEmit --incremental false -p tsconfig.app.json
npm.cmd exec -- tsc --noEmit --incremental false -p tsconfig.node.json
npm.cmd test
npm.cmd run build
```

## Companion Enterprise Lab

The supporting enterprise environment includes:

- Windows Server Active Directory Domain Services.
- Windows domain-joined workstation.
- Ubuntu Linux endpoint.
- Organizational units and security groups.
- Automated provisioning of 25 fictional employee accounts.
- Group Policy security configurations.
- Departmental access controls.
- Wazuh security monitoring across three managed endpoints.

Repository: [Enterprise Security Lab](https://github.com/davianc17/enterprise-security-lab)

## Privacy and Security

Sentinel permits new AI analysis only for findings imported as synthetic and connects to Ollama through a loopback IP. Origin is assigned by the importer. Keep operational and unclassified data out of the synthetic namespace. Run the unauthenticated application on loopback.

Private security evidence, local databases, environment configuration, and development dependencies are excluded from version control.

## Limitations

- Manual import and a bounded live Wazuh trial are verified. The connector has no background scheduler. Live PIT expiry, rollover, late arrivals, and throughput remain unmeasured. Checkpoints preserve nanoseconds, while normalized alert times use microseconds.
- The application is intended for local development and lacks application-level authentication and authorization for shared access.
- Model outputs are advisory. Accuracy, injection resistance, and real inference performance remain unmeasured.

## Roadmap

- Validate occurrence coverage and activation safeguards before enabling operational correlation. The current Linux SSH evaluator and case workflow are verified with synthetic fixtures. [Correlation audit](docs/correlation-foundation.md#consolidated-release-audit-over-7d23154)
- Evaluate a real local model on synthetic findings and review semantic support and uncertainty.
- Add shared deployment safeguards, including access control, evidence auditing, retention, and documented backup and restore.

## Author

**Davian Cabral**

Computer Science Honors Student — University of Rhode Island

[GitHub](https://github.com/davianc17)

## License

MIT License.
