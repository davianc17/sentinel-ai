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
5. Sentinel reads a bounded JSON batch, validates the supported Wazuh export shape, and normalizes timestamps and severity.
6. Structured alerts are stored in SQLite.
7. An analyst requests an AI-assisted investigation for a synthetic finding.
8. The backend combines event evidence with security reference knowledge.
9. Ollama generates a structured assessment locally.
10. Investigation results are validated and stored.
11. The analyst reviews the assessment and optionally exports an incident report.

## Manual Ingestion and Storage

- **Evidence.** The alert retains the original JSON source and, for wrapped hits, the complete JSON export document. The application stores the original timestamp and severity alongside UTC and severity-band values. Numeric levels map to informational (0–2), low (3–5), medium (6–9), high (10–12), and critical (13–15). Other values are unknown unless they already match a named band.
- **Identity and origin.** SQLite enforces uniqueness on `(origin, source_key, event_id)`. The ID comes from `wazuh.event.id`, the export document ID, or a fingerprint of the source JSON. The operator chooses the namespace and should reuse it for every export from the same feed. Duplicate inserts keep the first record.
- **Limits and transactions.** The server counts incoming bytes as they are read and accepts up to 10 MiB and 500 JSON documents. Invalid findings receive per-document failures. Accepted findings are written in one transaction with an atomic uniqueness check. Storage failures roll that transaction back.
- **Upgrade.** SQLite schema version 1 replaces the old global uniqueness constraint and preserves alert IDs and investigation links. Legacy rows retain their recorded evidence with unknown origin. Missing historical envelope and import-time data remain unavailable. Invalid legacy timestamps sort behind valid ones.
- **Queries.** The alert browser uses a UTC timestamp and alert ID as its keyset ordering and runs filters in SQLite. The dashboard retrieves aggregate counts and five recent findings without reading raw evidence or fetching every investigation.

## Security Design

- Loopback-only Ollama requests and new AI analysis limited to synthetic findings. The origin label is assigned by the importer.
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
