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
8. The backend projects allowlisted alert fields into a bounded evidence snapshot.
9. Ollama generates a structured assessment locally.
10. Investigation results are validated and stored.
11. The analyst reviews the assessment and optionally exports an incident report.

## Evidence-linked AI assessments

Assessment schema 2 gives each projected field a deterministic ID scoped to
the alert and interpreted against the snapshot for that investigation.
The prompt uses up to 12 normalized text fields, capped per field and at
8 KiB of serialized evidence in total. Truncation is recorded on each
excerpt. Raw records, analyst notes, and analyst disposition stay outside
the projection.

The model selects IDs for observed source values. The UI and report resolve
those selections to the stored values. This makes observed values directly
checkable and removes the model's ability to rewrite them in that section.
Inferences and hypotheses each cite at least one evidence ID. The server checks
that every cited ID exists in that run's snapshot and that IDs within a claim
are unique. Semantic support for an inference still requires analyst review.
Scarce evidence requires an inconclusive assessment with explicit uncertainty.
Recommendations are advisory text.

The backend sends a schema in the Ollama generation request and independently
validates the returned assessment. The HTTP transfer has a deadline and a
128 KiB streamed response limit. The assessment inside that response is
limited to 40 KiB, with field and collection limits in the schema. Invalid
outputs, provider errors, and timeouts return generic errors before any
investigation write. The application restricts generation to synthetic alerts
and a literal loopback address, blocks cloud model tags, and disables
redirects and environment proxies. The service at that address must itself
be trusted to run inference locally. [Ollama generation API](https://docs.ollama.com/api/generate)

SQLite schema 4 adds nullable investigation metadata. Successful runs store
the exact ordered evidence items sent in the prompt, the configured model
identifier, schema, prompt and projection versions, UTC analysis timestamp,
and duration in the same investigation row. Historical JSON retains its
legacy shape. New version metadata and snapshots are available for new runs.
A configured model tag identifies the requested model and can point to
different weights over time.

### Offline evaluation

From `backend`, run `python -B -m unittest test_ai_evaluation test_ai_investigations -v`.
The suite exercises the analyzer through HTTPX MockTransport and the API
through temporary SQLite databases. Fixtures cover Windows and SSH failures,
file integrity monitoring, suspicious PowerShell, benign policy inventory,
ambiguous evidence, and instructions embedded in telemetry.

| Dimension | Offline verification |
|---|---|
| Schema compliance | Accepts well-formed versioned assessments and rejects malformed or incomplete responses. |
| Evidence references | Rejects fabricated and duplicate IDs before persistence. |
| Factual consistency | Displays the stored source value for every observation. Rejects a free-text observation even when it cites a real ID. |
| Semantic reasoning | Demonstrates that a supported ID can accompany a semantically unsupported inference. Real evaluation requires analyst scoring against known evidence. |
| Prompt injection | Checks that embedded instructions stay in the evidence payload and that the request exposes no tools. Real resistance requires evaluation with actual model responses. |
| Operational reliability | Checks response bounds, deadline, provider failure mapping, legacy reads, and absence of persisted failures. Latency of real inference remains unmeasured. |

For future model evaluation, record the model tag and resolved model revision
where available, hardware, run count, and warmup conditions. Use the synthetic
fixtures with an analyst rubric for support, uncertainty, and instruction
following. Record rejected responses separately from unsupported claims in
accepted responses.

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
