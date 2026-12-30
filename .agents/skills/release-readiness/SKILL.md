---
name: release-readiness
description: >-
  Use when preparing a Sentinel AI milestone closeout, checking uncommitted
  changes, validating CI parity, or assessing readiness before a commit or release.
---

# Release Readiness

Never commit, push, tag, or publish changes without explicit user approval.

## Pre-Release Checklist

1. **Git hygiene**: inspect `git status --short --branch` and `git diff --stat`; run `git diff --check` to catch whitespace errors. Confirm `main` is preserved when working on a refactor or feature branch.
2. **Database safety**: confirm `backend/data/sentinel.db` was not modified by tests and document that users must stop the app and back up `backend/data` before upgraded startup.
3. **Secret and artifact check**: verify no `.env`, credentials, private telemetry, `node_modules/`, `dist/`, or temporary scratch files are staged or untracked for commit.
4. **Verification parity**: run the backend and frontend checks listed in `testing-regression` so results match `.github/workflows/ci.yml`.
5. **Known limitations**: explicitly list unresolved warnings, unverified live paths (SIEM-01 connector, real-model evaluation), and deferred scope (authentication, correlation, shared deployment).
6. **Documentation sync**: confirm `AGENTS.md` (when milestone completes), `docs/handoff.md`, and `docs/benchmarks.md` (when measurements change) match the verified state.
7. **Commit recommendation**: propose a clear, descriptive commit message for the user to approve rather than committing directly.
