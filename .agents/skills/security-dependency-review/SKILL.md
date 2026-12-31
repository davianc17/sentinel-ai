---
name: security-dependency-review
description: >-
  Use when auditing Sentinel AI trust boundaries, input validation, TLS and
  provider controls, secrets hygiene, CI workflows, or Python/npm dependencies.
---

# Security and Dependency Review

Treat all imported telemetry, filenames, JSON bodies, and AI model outputs as untrusted input.

## Trust Boundary Checks

- **Manual ingestion** (`backend/app/routers/alerts.py`, `normalizer.py`): enforce streaming byte cap (`MAX_IMPORT_BYTES`), document count cap (`MAX_IMPORT_DOCUMENTS`), strict `application/json`, non-finite JSON rejection, and valid UTF-8.
- **Wazuh connector** (`backend/app/services/wazuh_config.py`, `wazuh_transport.py`): require HTTPS origin without inline credentials/path, verified TLS (`CERT_REQUIRED` + hostname check), disabled redirects and `trust_env`, bounded page/byte/retry limits, and index-scoped read-only targets.
- **Local AI boundary** (`backend/app/services/analyzer.py`, `routers/alerts.py`): require `alert.origin == "synthetic"`, literal loopback IP for `OLLAMA_BASE_URL`, reject `:cloud` / `-cloud` model tags, disable redirects and `trust_env`, and expose no tool calls in the Ollama payload.
- **Frontend output safety** (`frontend/src/utils/report.ts`, JSX): keep Markdown escaping intact in `downloadIncidentReport`; never introduce `dangerouslySetInnerHTML`.
- **Error disclosure**: verify HTTP errors and CLI exit messages never leak credentials, raw stack traces, or upstream provider response bodies.

## Secrets and Repository Hygiene

- Verify `.env`, `backend/data/sentinel.db`, `node_modules/`, `dist/`, and local Wazuh config files remain untracked and ignored by `.gitignore`.
- Flag hardcoded credentials, API keys, private keys, or operational lab logs before any commit or publication.

## Dependency and CI Review

- Backend: verify `backend/requirements.txt` pins exact versions and passes `python -m pip check`. Note whether `requirements.txt` mixes direct and transitive dependencies without hashes.
- Frontend: verify `frontend/package-lock.json` is intact and used via `npm ci` in CI.
- CI (`.github/workflows/ci.yml`): confirm least-privilege `permissions: contents: read`, note unpinned action tags vs. commit SHAs, and verify new security checks do not weaken existing gates.
- Do not install external packages, plugins, or run remote install scripts without explicit user approval.
