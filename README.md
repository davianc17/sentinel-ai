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
- Wazuh JSON ingestion, normalization, and deduplication.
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

Ensure Ollama is running before requesting an investigation.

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
2. Select Import Security Findings.
3. Upload `samples/example-alerts.json`.
4. Navigate to Security Alerts.
5. Select an alert and run an AI investigation.

The included dataset contains four synthetic security findings modeled after controlled lab scenarios. It does not contain original private security telemetry.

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

### Verification Results

- Original Wazuh finding normalization: 4/4 passed.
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
python test_normalizer.py
python -m compileall app
python -m pip check
```

Frontend:

```powershell
cd frontend
npm.cmd run lint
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

Sentinel uses local AI inference by default. No paid AI API or external AI API key is required.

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
