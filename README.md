# Sentinel AI

**Local AI-powered security operations and incident investigation platform.**

Sentinel AI transforms Wazuh security findings into structured, actionable investigations using local large language model inference. Developed alongside a virtualized enterprise cybersecurity home lab, Sentinel demonstrates the integration of security monitoring, full-stack software engineering, and applied artificial intelligence.

## Video Demonstration

[![Watch the Sentinel AI Demonstration](https://img.youtube.com/vi/to7COcyVQFg/maxresdefault.jpg)](https://www.youtube.com/watch?v=to7COcyVQFg)

[Watch the full demonstration on YouTube](https://www.youtube.com/watch?v=to7COcyVQFg)

## Application Preview

![Sentinel Security Dashboard](screenshots/dashboard.png)

## Features

- Security operations dashboard with severity visualization.
- Bounded manual Wazuh JSON import with source-scoped deduplication and retained evidence.
- Searchable security alerts with severity and asset filtering.
- Local AI-assisted incident investigations.
- Security reference knowledge for contextual event interpretation.
- Persistent investigation history.
- MITRE ATT&CK context.
- Markdown incident report export.
- Observed asset inventory.
- Backend and AI inference health monitoring.

## AI-Assisted Investigation

![AI Investigation](screenshots/ai-investigation.png)

Sentinel uses Qwen3 8B through Ollama to generate structured security assessments, including:

- Risk classification and incident summary.
- Supporting evidence.
- Possible benign explanations.
- MITRE ATT&CK analysis.
- Investigation and remediation recommendations.
- Uncertainties requiring human verification.

AI-generated assessments support analyst decision-making and do not independently establish whether a security incident has occurred.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React, TypeScript, Vite |
| Styling | Tailwind CSS |
| Visualization | Recharts |
| Backend | Python, FastAPI |
| Database | SQLite, SQLAlchemy |
| AI inference | Ollama, Qwen3 8B |
| SIEM | Wazuh |
| Virtualization | VMware Workstation |

## Architecture

Sentinel operates independently of the enterprise lab through exported JSON security findings.

```mermaid
flowchart TD
    A[Windows and Linux Endpoints] --> B[Wazuh SIEM]
    B -->|Manual JSON Export| C[FastAPI Backend]
    C <--> D[(SQLite Database)]
    C <--> E[Ollama - Qwen3 8B]
    C <--> F[React Frontend]
    F --> G[Incident Report Export]
```

See [Architecture Documentation](docs/architecture.md) for additional details.

## Getting Started

### Prerequisites

- Python 3.12
- Node.js and npm
- Git
- Ollama
- Sufficient system memory for local model inference

### Clone the Repository

```bash
git clone https://github.com/davianc17/sentinel-ai.git
cd sentinel-ai
```

### Configure Local AI

Install Ollama from https://ollama.com and download the model:

```bash
ollama pull qwen3:8b
```

Ensure Ollama is running before requesting a new investigation of synthetic telemetry.
Configure Ollama with a loopback IP address. Operational and unknown-origin findings can be reviewed locally and their saved investigation history remains available.

### Backend Setup — Windows PowerShell

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python -m uvicorn app.main:app --reload
```

The backend runs at http://127.0.0.1:8000.

For an existing installation, stop Sentinel and back up the `backend/data` directory before the first startup with the new version. Startup applies the SQLite migration. Existing alert and investigation IDs are retained. Legacy findings are labeled **Unknown origin** and their import times remain unknown. To roll back to the earlier application version, restore the pre-upgrade backup.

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
5. Select an alert and run an AI investigation.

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

## Security Validation

Sentinel was developed and evaluated using findings collected from a virtualized enterprise environment.

| Scenario | Detection Source |
|---|---|
| Windows failed authentication | Windows Security Event 4625 |
| Linux failed SSH authentication | Linux authentication logs |
| File integrity modification | Wazuh FIM |
| PowerShell script execution | Windows Event 4104 |

The project also explored false-positive interpretation, particularly distinguishing password policy inspection from actual credential discovery.

### Verified Engineering Results

- The dashboard backend used **4 SQL SELECTs instead of 10,001** at 5,000 synthetic alerts, a **99.96% reduction** in a seven-run comparison against the reconstructed legacy query path.
- **9 HTTP and migration tests** and **4 normalization fixtures** passed in each of three isolated runs. Eight overlapping submissions produced one stored event and seven duplicate responses per run.

The benchmark record includes raw timing samples, commands, limitations, historical results, and potential resume phrasing. [Engineering benchmarks](docs/benchmarks.md)

### Historical Release Verification

- Original Wazuh finding normalization: 4/4 reported at release.
- Synthetic sample normalization: 4/4 passed.
- Frontend ESLint: passed.
- TypeScript compilation: passed.
- Production frontend build: passed.
- Python compilation: passed.
- Python dependency integrity: passed.
- Duplicate import handling: manually verified.
- Investigation persistence and report export: manually verified.

### Run Tests

Backend:

```powershell
cd backend
python -m unittest discover -v
python test_normalizer.py
python -m compileall app
python -m pip check
```

Frontend:

```powershell
cd frontend
npm.cmd run lint
npm.cmd exec -- tsc --noEmit --incremental false -p tsconfig.app.json
npm.cmd exec -- tsc --noEmit --incremental false -p tsconfig.node.json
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

- Manual SIEM data ingestion.
- No application-level authentication or authorization.
- Limited automated test coverage.
- AI-generated assessments may contain factual inaccuracies.
- Local inference performance depends on available hardware.
- Intended for local development and educational use, not production deployment.

## Roadmap

- Automated SIEM integration.
- Expanded security knowledge and retrieval.
- Authentication and role-based access control.
- Containerized deployment.
- Automated integration testing.
- Expanded incident management workflows.

## Author

**Davian Cabral**

Computer Science Honors Student — University of Rhode Island

[GitHub](https://github.com/davianc17)

## License

MIT License.
