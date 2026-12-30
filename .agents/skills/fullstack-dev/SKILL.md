---
name: fullstack-dev
description: >-
  Use when implementing or refactoring approved backend (FastAPI, SQLAlchemy,
  Pydantic) or frontend (React, TypeScript, Vite, Tailwind) changes in Sentinel AI.
---

# Backend and Frontend Development

Keep edits minimal, type-safe, and faithful to existing Sentinel AI conventions in [AGENTS.md](../../../AGENTS.md).

## Backend Conventions (`backend/app/`)

- FastAPI routers use `Depends(get_db)` for SQLite sessions and explicit Pydantic v2 `response_model`s from `app/schemas.py`.
- Keep all external endpoints bounded: validate byte size during streaming, enforce document/page limits, disable redirects and `trust_env`, and return generic error messages to callers.
- Wrap mutating SQLite writes (`import`, `review`, `analyze`, `wazuh_ingestion`) in explicit transactions with `db.rollback()` on failure.
- Prefer UTC ISO-8601 strings ending in `Z` for API timestamps, matching `normalize_timestamp` and `utc_text`.
- When adding or modifying `Alert` fields, check `models.py`, `migrations.py`, `schemas.py`, `normalizer.py`, `alert_queries.py`, and frontend `types/security.ts` together.

## Frontend Conventions (`frontend/src/`)

- Route all HTTP requests through `frontend/src/services/api.ts`; pass `AbortSignal` for filterable/paginated views.
- Mirror backend schemas accurately in `frontend/src/types/security.ts` (including discriminated unions for legacy vs. schema v2 `Investigation.analysis`).
- Use `utf-8` file encoding strictly to prevent mojibake characters in UI copy.
- Handle invalid route params, loading states, error banners, and stale/unavailable service states explicitly.
- Reuse shared UI helpers (`SeverityBadge.tsx`, `AnalysisPanel.tsx`) instead of duplicating severity color maps or report formatting logic.
- On Windows PowerShell, invoke npm with `npm.cmd`.

## Verification

Run the relevant checks from the `testing-regression` skill before finishing. Never commit or push without explicit approval.
