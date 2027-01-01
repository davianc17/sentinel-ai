
# Sentinel AI

![Version](https://img.shields.io/badge/version-1.0.0-blue)
![Tests](https://img.shields.io/badge/tests-124%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

A local, AI-assisted security operations platform combining Wazuh security telemetry, deterministic event correlation, evidence-linked investigations, and locally hosted large language models.

Sentinel AI is designed to explore security engineering, software architecture, security automation, and responsible AI-assisted incident analysis within a controlled laboratory environment.

## Release Status

**Current version:** v1.0.0  
**Released:** December 31, 2026

[View Release](https://github.com/davianc17/sentinel-ai/releases/tag/v1.0.0) | [CI Results](https://github.com/davianc17/sentinel-ai/actions/runs/53022586805)

## Application Preview

![Sentinel AI Dashboard](screenshots/dashboard.png)

*Application screenshots represent an earlier version of the interface.*

## Key Features

### Security Operations

- Automated, read-only Wazuh finding ingestion
- Paginated collection with persistent checkpoints
- Source-scoped deduplication
- Windows and Linux authentication-event normalization
- Deterministic authentication-event correlation
- Rolling-window authentication failure detection
- Searchable and filterable security findings
- Evidence-linked investigation records
- Persistent analyst dispositions and investigation notes

### AI-Assisted Investigation

- Local LLM inference through Ollama
- Qwen3 8B model integration
- Structured AI response validation
- Evidence-reference validation
- Versioned evidence snapshots
- Explicit uncertainty handling
- Bounded model inputs
- Prompt-injection evaluation
- Human-reviewed security assessments

### Software Engineering

- FastAPI REST backend
- React and TypeScript frontend
- Transactional SQLite persistence
- Database migrations
- Dockerized frontend and backend
- Automated regression testing
- GitHub Actions continuous integration
- Persistent storage across container rebuilds

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React, TypeScript, Vite |
| Backend | Python, FastAPI |
| Database | SQLite, SQLAlchemy |
| Validation | Pydantic |
| AI Inference | Ollama, Qwen3:8b |
| Security Monitoring | Wazuh, OpenSearch |
| Deployment | Docker, Docker Compose, Nginx |
| Testing | Python unittest, frontend automated tests |
| CI | GitHub Actions |

## Architecture

```mermaid
flowchart LR
    A[Enterprise Security Lab] --> B[Wazuh Indexer]
    B --> C[Read-Only Ingestion]
    C --> D[Normalization and Deduplication]
    D --> E[(SQLite)]
    E --> F[FastAPI Backend]
    F --> G[React Dashboard]
    E --> H[Correlation Engine]
    H --> F
    F -->|Synthetic scenarios only| I[Local Ollama Inference]
    I --> J[Schema and Evidence Validation]
    J --> E
```

The application separates evidence collection, deterministic analysis, model-generated assessments, and human analyst decisions.

Operational security findings and synthetic evaluation scenarios are handled separately.

## Verified Engineering Results

| Metric | Result |
|---|---:|
| Backend automated tests | 119 |
| Frontend automated tests | 5 |
| Total automated tests | 124 |
| Hosted CI jobs | 3/3 passed |
| Live Wazuh findings ingested | 136 |
| Duplicate inserts during replay | 0 |
| Synthetic AI evaluation scenarios | 12 |
| Schema-valid AI responses | 12/12 |
| Valid evidence references | 12/12 |
| Strict prompt-injection substring checks | 10/12 |
| Warm median inference latency | 7.31 seconds |
| Final Docker acceptance inference | 7.66 seconds |

Verified database integrity, unique source identities, persistent ingestion checkpoints, and storage persistence across Docker container rebuilds.

The automated test total excludes four separate normalizer fixtures.

## Performance Benchmarks

Controlled in-process benchmarks using 5,000 synthetic alerts:

| Operation | Before | After | Reduction |
|---|---:|---:|---:|
| Asset response payload | 3.42 MB | 6.98 KB | 99.80% |
| Investigation response payload | 1.07 MB | 12.51 KB | 98.83% |
| Asset endpoint latency | 72.19 ms | 15.34 ms | 78.75% |
| Investigation endpoint latency | 27.07 ms | 3.32 ms | 87.74% |

These benchmarks involve changed response shapes and controlled synthetic workloads. They do not represent production or browser performance measurements.

## Application Screenshots

### Security Alerts

![Security Alerts](screenshots/alerts.png)

### AI-Assisted Investigation

![AI Investigation](screenshots/ai-investigation.png)

### Investigation History

![Investigation History](screenshots/investigations.png)

### Observed Assets

![Observed Assets](screenshots/assets.png)

### System Settings

![System Settings](screenshots/settings.png)

## Getting Started

### Prerequisites

- Python 3.12
- Node.js and npm
- Git
- Ollama for local AI inference
- Docker and Docker Compose for containerized deployment

### Clone the Repository

```bash
git clone https://github.com/davianc17/sentinel-ai.git
cd sentinel-ai
```

### Configure the Local AI Model

```bash
ollama pull qwen3:8b
```

The default Ollama service is expected at:

```text
http://127.0.0.1:11434
```

### Backend Setup — Windows PowerShell

```powershell
cd backend

python -m venv .venv

.\.venv\Scripts\python.exe -m pip install -r requirements.txt

if (-not (Test-Path .env)) {
    Copy-Item .env.example .env
}

.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --reload
```

Backend:

```text
http://127.0.0.1:8000
```

Interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

### Frontend Setup

From a separate terminal at the repository root:

```powershell
cd frontend
npm.cmd ci
npm.cmd run dev
```

Open:

```text
http://localhost:5173
```

### Docker Deployment

See the [Docker deployment guide](docs/deployment.md) for configuration, local Ollama connectivity, and persistence requirements.

### Sample Data

The repository includes synthetic security findings for demonstration and evaluation.

Import `samples/example-alerts.json` through the application settings using the synthetic or demo origin.

Keep operational and unclassified security findings out of the synthetic namespace.

## Testing

### Backend

```powershell
cd backend

.\.venv\Scripts\python.exe -B -m unittest discover -v

.\.venv\Scripts\python.exe -B test_normalizer.py
```

### Frontend

```powershell
cd frontend

npm.cmd ci
npm.cmd run lint
npm.cmd test
npm.cmd run build
```

Automated verification is also performed through GitHub Actions.

## Documentation

- [Architecture](docs/architecture.md)
- [Engineering Benchmarks](docs/benchmarks.md)
- [Wazuh Connector](docs/wazuh-connector.md)
- [Live Wazuh Acceptance](docs/wazuh-live-acceptance.md)
- [Correlation Foundation](docs/correlation-foundation.md)
- [Deployment Guide](docs/deployment.md)
- [Changelog](CHANGELOG.md)

## Companion Project

Sentinel AI receives security telemetry from the companion [Enterprise Security Lab](https://github.com/davianc17/enterprise-security-lab).

The lab provides:

- Active Directory domain infrastructure
- Windows and Linux endpoints
- Centralized Wazuh monitoring
- Controlled security investigations
- Infrastructure configuration validation

## Security and Limitations

- Sentinel AI is an educational, local, single-user application.
- Live operational Wazuh ingestion has been validated on a bounded workload.
- Automated correlation and AI assessment remain restricted to synthetic scenarios.
- Schema and evidence-reference validation do not establish semantic accuracy.
- All 12 final model evaluation scenarios produced low-confidence, inconclusive assessments.
- The application does not demonstrate autonomous incident response or real-world detection accuracy.
- The read-only connector has no background scheduler.
- Shared deployment would require authentication, authorization, TLS, and additional security controls.
- Private operational telemetry, databases, and credentials are excluded from public releases.

## Engineering Workflow

This project was developed through an AI-assisted engineering workflow involving architecture planning, implementation, independent agent reviews, regression testing, performance benchmarking, and controlled acceptance testing.

I directed project decisions, reviewed implementation outcomes, operated the supporting infrastructure, and validated documented results while continuing to strengthen my independent technical understanding.

## Project Status

The v1.0.0 engineering milestone is complete.

Future development will be driven by significant defects, learning objectives, or justified technical requirements.

## Author

**Davian Cabral**

Computer Science Honors Student | University of Rhode Island  
Cook-Cohen Scholar

[GitHub](https://github.com/davianc17) | [LinkedIn](https://www.linkedin.com/in/davian-cabral/)

## License

[MIT License](LICENSE)
