---
name: docs-knowledge-transfer
description: >-
  Use when updating Sentinel AI documentation, handoff notes, benchmark logs,
  or architectural explanations so docs stay accurate and compatible across agents.
---

# Documentation and Knowledge Transfer

Keep documentation grounded in the live repository and easy for a computer science student to learn from.

## Canonical Files and Ownership

- `AGENTS.md`: Canonical project instructions, architectural decisions, verified progress, and approved roadmap. Do not duplicate its contents elsewhere.
- `GEMINI.md`: Thin entry point that imports `@./AGENTS.md`. Keep it intact.
- `docs/handoff.md`: Point-in-time snapshot of branch, milestone status, latest verified checks, open limitations, and next steps. Update after each milestone or session boundary.
- `docs/benchmarks.md`: Append-only record of reproduced measurements and historical reports. Never delete or overwrite dated entries; always state commit/state, command, environment, dataset size, sample size, and limits.
- `docs/developer-guide.md`: Student-oriented walkthrough of the actual codebase, data flow, tradeoffs, and exercises.
- `docs/architecture.md` and `docs/wazuh-connector.md`: Focused design and connector references.

## Writing Standards

- Explain *why* a design choice was made and its tradeoffs rather than narrating every line of code.
- Link directly to existing repo files using relative Markdown links.
- Clearly distinguish **implemented**, **mocked/offline verified**, **historical**, and **pending/unverified** capabilities.
- Keep `README.md` concise and free of exaggerated claims.
- Do not recreate `CLAUDE.md`.
