# Sentinel AI — Technical Interview Walkthrough

A concise guide to explaining Sentinel AI's key engineering decisions and trade-offs.

## 1. Elevator Pitch
Sentinel AI is a local-first Security Operations Center (SOC) application demonstrating **reliable security telemetry ingestion** (Wazuh 5.0 / OpenSearch 3.6.0), **deterministic evidence-first correlation** (`CORR-001` / `CORR-002`), and **evidence-grounded local AI assistance** (Ollama `qwen3:8b`) — built with explicit trust boundaries so AI assists analysts rather than replacing deterministic controls.

## 2. Five Decisions & Trade-Offs to Highlight

1. **Deterministic Correlation *Before* AI**
   - *Decision:* Keep authentication extraction (`auth_events.py`), timeline building (`auth_timeline.py`), rule evaluation (`auth_rules.py`), persistent cases (`correlation_cases.py`), and AI assessments (`correlation_analyzer.py`) strictly separate.
   - *Trade-off:* More explicit code and dataclasses, but zero hallucinated counts, full auditability, and analyst dispositions can never be overwritten by rule replays or model outputs.

2. **Finding ≠ Underlying Event ≠ Authentication Attempt**
   - *Decision:* Wazuh finding identity uses `sha256([_index, _id])`; native Windows record identity uses `host + channel + EventRecordID + SystemTime` (never `ActivityID`); PAM companions are displayed separately without inflating primary failure counts; `S-1-0-0` and unmapped short Linux hostnames fail closed.
   - *Trade-off:* Lower recall on incomplete logs, dramatically fewer false correlations (as validated in the lab where 6 reported Windows submissions produced 7 `4625` records and 5 SSH failures produced 10 Wazuh findings).

3. **Evidence-ID Citation Grounding for Local AI**
   - *Decision:* The model receives up to 8 KiB of allowlisted, versioned evidence items (`e01`..`eN`). It can only select IDs for `observed_facts`; UI and Markdown reports resolve exact stored source values.
   - *Trade-off:* Schema/citation validation guarantees *reference integrity* (no fabricated IDs), while semantic support still requires human review.

4. **SQLite Scalability & Atomic Migrations (`v0 → v8`)**
   - *Decision:* Chose SQLite with `PRAGMA foreign_keys = ON`, transactional `PRAGMA user_version` migrations, keyset pagination, and SQL aggregations instead of introducing PostgreSQL/Alembic prematurely.
   - *Measured impact:* Dashboard reads dropped from **10,001 → 4 SQL SELECTs** at 5,000 synthetic alerts (99.96%); Assets payload dropped **3.42 MB → 6.98 KB** (99.80%); Investigations payload dropped **1.07 MB → 12.51 KB** (98.83%).

5. **Security Boundaries by Construction**
   - Loopback-only Ollama URLs, synthetic-only AI gate, streaming byte caps on untrusted JSON imports, DTD/XXE-safe bounded XML parsing for Windows `event.original`, verified TLS on the Wazuh connector, and Markdown escaping in exported reports.
   - *Known limitation:* Unauthenticated single-user local app — shared/remote deployment explicitly requires auth, RBAC, and audit logging first.
