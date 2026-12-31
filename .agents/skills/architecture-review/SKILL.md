---
name: architecture-review
description: >-
  Use when auditing Sentinel AI architecture, evaluating proposed refactors,
  checking layer boundaries, or reviewing database schema and query design.
---

# Architecture Review and Maintainability

Review changes against Sentinel AI's actual layered architecture before approving or implementing structural refactors. Canonical project rules remain in [AGENTS.md](../../../AGENTS.md).

## Layer Boundaries

- `backend/app/routers/`: HTTP parsing, status codes, dependency injection, and response serialization only (`alerts.py`, `alert_queries.py`, `investigations.py`). Flag business logic, external HTTP calls, or complex normalization inside routers.
- `backend/app/services/`: Deterministic domain logic decoupled from FastAPI:
  - `normalizer.py`: Timestamp/severity normalization and evidence extraction.
  - `analyzer.py`: Evidence projection, loopback Ollama client, and structured output validation.
  - `wazuh_config.py`, `wazuh_transport.py`, `wazuh_ingestion.py`: Read-only indexer config, HTTPS transport, and checkpointed pagination.
- `backend/app/models.py` and `backend/app/migrations.py`: SQLAlchemy models and transactional `PRAGMA user_version` migrations. Keep `Alert` column widths consistent with `normalizer.py` validation limits.
- `frontend/src/services/api.ts` and `frontend/src/types/security.ts`: Single API client and contract mirror for backend Pydantic schemas.

## Review Checklist

1. Confirm each finding cites a real file path and distinguishes genuine defects (correctness, safety, scalability, dead code, contract drift) from stylistic preferences.
2. Check query shape: verify list/dashboard endpoints defer `raw_data` and `raw_document` and use SQLite aggregates or keyset pagination rather than bulk reads.
3. Verify schema changes add an idempotent step in `backend/app/migrations.py`, bump `SCHEMA_VERSION`, preserve existing IDs and foreign keys, and roll back cleanly on failure.
4. Check for duplicate constants or drift between backend and frontend (for example, allowed dispositions, model display names, max lengths, and timestamp parsing).
5. Flag unused modules (such as `backend/app/services/security_knowledge.py`) before adding new abstractions around them.
6. Respect project scope: do not propose Docker, PostgreSQL, Kubernetes, or new frameworks unless explicitly requested.

## Verification

Confirm no live database (`backend/data/sentinel.db`) was modified and summarize prioritized findings with severity, file reference, concrete risk, and smallest safe fix.
