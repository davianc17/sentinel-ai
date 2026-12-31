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

### Security & Boundaries
- AI inference restricted to `origin="synthetic"` and literal loopback `OLLAMA_BASE_URL` (no cloud model tags, no redirects, no environment proxies, no tool calls).
- Operational correlation evaluation disabled pending independent live acceptance and a validated production lateness horizon.
- Single-user loopback deployment only; shared/remote deployment requires authentication, authorization, and evidence access auditing.
