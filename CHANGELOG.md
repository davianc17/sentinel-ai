# Changelog

All notable changes to Sentinel AI are documented here.

## [1.0.0] — Pending Release Approval (December 31, 2026)

Portfolio release candidate built on `refactor/engineering-quality` (untagged, local only).

### Added
- **Deterministic Linux SSH correlation (`CORR-001` / `CORR-002`):** Pure, nanosecond-accurate rule evaluator (`auth_rules.py`) strictly scoped to validated Linux SSH password primary records, rejecting `mechanism=None` and enforcing explicit occurrence coverage and lateness horizons. Operational evaluation remains disabled (`allow_operational=False`).
- **Safe Windows XML & identity classification:** Bounded, DTD/XXE-safe `event.original` parser (`windows_xml.py`), Windows `4624` Type 10 primary vs. Type 3 contextual handling, `4625` Type 3 non-RDP handling, explicit-only source-scoped Linux `DeviceIdentityMapping`, Windows UPN + placeholder `"-"` support, and `S-1-0-0` unresolved handling.
- **Persistent correlation cases (SQLite schema v7) & AI correlation assessments (schema v8):** Replay-safe `correlation_cases` table keeping deterministic rule matches and analyst dispositions strictly separate from AI `correlation_assessments`.
- **Bounded API & React dashboard integration:** Paginated `/api/correlation-cases`, detail view with separate PAM companion evidence, analyst review persistence, `/correlations` UI with readable/exact timestamps, human-readable coverage labels, non-compromise caveats, and `/correlations` AI-assisted analysis for synthetic cases only.
- **Read-only Wazuh 5.0 / OpenSearch 3.6.0 connector & live acceptance:** Per-run PIT + `_shard_doc` pagination, 9-digit UTC nanosecond checkpoint precision, `SENTINEL_DATA_DIR` isolation, and read-only `/api/wazuh-sources` status panel.
- **Scalable Assets & Investigations endpoints:** `GET /api/assets` and `GET /api/investigations-page` (cutting 5,000-alert payloads by 99.80% and 98.83% respectively).
- **Containerization & CI:** Multi-stage `backend/Dockerfile`, `frontend/Dockerfile` (unprivileged nginx), loopback-only `docker-compose.yml`, `.dockerignore`, `docs/deployment.md`, and GitHub Actions Docker/backend/frontend checks.
- **Developer experience & cross-agent skills:** 7 canonical `.agents/skills/*/SKILL.md` skills, `docs/developer-guide.md`, `docs/authentication-validation.md`, and `docs/interview-walkthrough.md`.

### Verification Update — Final v1.0 Release Acceptance (December 31, 2026)
- Verified Docker Compose build & runtime (`sentinel-v1-accept`, Engine 29.10.2, Compose 5.8.1): non-root containers, loopback-only bindings, memory/CPU limits, `v7 -> v8` migration, backup/restore SHA-256 parity, and persistence across container recreation.
- Added subdirectory `backend/.dockerignore` and `frontend/.dockerignore` so Docker build contexts exclude local databases, secrets, caches, and node_modules (`2.97 kB` backend, `1.52 kB` frontend; zero `.db`/`.env*`/`.pem`/`.key` in images).
- Completed containerized browser acceptance across `/`, `/correlations`, `/alerts`, `/alerts/abc`, `/assets`, `/investigations`, and `/settings` with zero console errors and graceful `503` handling when Ollama is unreachable from container loopback.
- Completed semantic inspection of full raw `qwen3:8b` 12-scenario synthetic outputs: strict substring flags (`09`, `10`) are token-echo quoting rather than instruction compliance; all 12 outputs conservatively returned `inconclusive`/`low` due to `unknown_not_guaranteed` telemetry completeness and `synthetic` origin.
- The recorded `npm audit --omit=dev` found no production advisories at the time of the acceptance run.

### Security & Boundaries
- AI inference is restricted to `origin="synthetic"`. Literal loopback Ollama is supported by default. Docker Desktop host access requires explicit opt-in and a private-address DNS preflight. The connection resolves the hostname again. See the [deployment guide](docs/deployment.md#host-ollama-connectivity-opt-in-docker-host-gateway).
- Operational correlation evaluation disabled pending independent live acceptance and a validated production lateness horizon.
- Single-user loopback deployment only; shared/remote deployment requires authentication, authorization, and evidence access auditing.
