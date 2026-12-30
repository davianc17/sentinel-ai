---
name: testing-regression
description: >-
  Use when running, writing, or debugging automated backend tests, frontend
  checks, or benchmark scripts in Sentinel AI.
---

# Automated Testing and Regression Prevention

Always test against isolated temporary SQLite databases and mocked external providers. Never run tests against `backend/data/sentinel.db` or live lab infrastructure.

## Standard Verification Commands (Windows PowerShell)

Backend (from `backend/`):

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -v
.\.venv\Scripts\python.exe -B test_normalizer.py
.\.venv\Scripts\python.exe -B -m pip check
```

Frontend (from `frontend/`):

```powershell
npm.cmd run lint
node node_modules/typescript/bin/tsc --noEmit --incremental false -p tsconfig.app.json
node node_modules/typescript/bin/tsc --noEmit --incremental false -p tsconfig.node.json
npm.cmd run build
```

Note: On Windows, FastAPI `TestClient` may stall in asyncio socket-pair setup inside restricted execution sandboxes. Re-run outside the restricted sandbox only when that stall occurs.

## Writing Regression Tests

- Inherit from `IsolatedDatabase` in `backend/test_ingestion.py` for any test touching SQLite.
- Use `httpx.MockTransport` for Ollama (`analyzer.py`) and Wazuh (`wazuh_transport.py`) tests; never send network requests in unit tests.
- When fixing a bug or boundary condition, add at least one focused negative test (for example: invalid input, rollback on DB failure, oversized payload, stale cursor, or malformed provider output).
- Keep synthetic fixtures clearly synthetic (`origin="synthetic"`, reserved domains like `example.test`, documentation IPs like `192.0.2.x`).

## Benchmarks

For changes affecting ingestion or query paths, run `benchmark_dashboard.py` or `benchmark_ingestion.py` from `backend/` and append comparable measurements to `docs/benchmarks.md` without altering historical entries.

## Reporting

Never claim a check passed unless you ran it in the current session. Note known warnings separately (for example, Vite's 500 kB chunk warning or Starlette's TestClient transport deprecation warning).
