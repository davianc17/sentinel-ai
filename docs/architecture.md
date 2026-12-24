# Sentinel AI — System Architecture

## Overview

Sentinel AI is a locally hosted security operations and incident investigation platform developed alongside a virtualized enterprise cybersecurity home lab.

The application transforms exported Wazuh security findings into structured alerts and uses local large language model inference to assist with incident triage.

## Technology Stack

| Layer | Technology |
|---|---|
| Frontend | React, TypeScript, Vite |
| Styling | Tailwind CSS |
| Visualization | Recharts |
| Backend | Python, FastAPI |
| ORM | SQLAlchemy |
| Database | SQLite |
| AI inference | Ollama, Qwen3 8B |
| Security monitoring | Wazuh |
| Virtualization | VMware Workstation |

## Data Flow

1. Enterprise endpoints generate security telemetry.
2. Wazuh agents collect and forward security events.
3. Wazuh processes events into security findings.
4. An analyst exports selected findings as JSON.
5. Sentinel imports, normalizes, and deduplicates the findings.
6. Structured alerts are stored in SQLite.
7. An analyst requests an AI-assisted investigation.
8. The backend combines event evidence with security reference knowledge.
9. Ollama generates a structured assessment locally.
10. Investigation results are validated and stored.
11. The analyst reviews the assessment and optionally exports an incident report.

## Security Design

- Local AI inference without external API credentials.
- Environment-based configuration.
- Separation of application code and private security evidence.
- Structured AI response validation.
- Duplicate event detection.
- Instructions treating imported evidence as untrusted data.
- Human verification of AI-generated conclusions.

## Current Limitations

- Manual JSON ingestion rather than continuous SIEM integration.
- No application-level authentication or role-based authorization.
- Limited security reference knowledge.
- AI assessments may contain factual errors.
- Limited automated testing.
- Designed for local development, not production deployment.

## Future Development

- Automated Wazuh integration.
- Authentication and role-based access control.
- Expanded security knowledge and retrieval.
- Automated integration and security testing.
- Containerized deployment.
- Incident management workflows.