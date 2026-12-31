# Deterministic correlation foundation — Milestone 1

The backend extracts authentication-related evidence and builds read-only timelines from stored alerts. This milestone supplies evidence for a later evaluator. Neither `CORR-001` nor `CORR-002` is implemented.

## Review findings and corrections

| Severity | Defect in the draft | Correction |
|---|---|---|
| High | A log-record identity was treated as a distinct authentication attempt. One interaction can produce endpoint, Kerberos, or PAM records, each with its own identity. | The timeline preserves log-event groups and supporting findings. Every entry is ineligible for attempt thresholds until a source-specific mapping identifies an actual attempt. |
| High | Window selection used Wazuh receipt time. A late-arriving event could be omitted or put in the wrong sequence. | Extract explicit occurrence time, retain nine fractional digits, and apply exact half-open bounds after a bounded source scan. Missing or contradictory timestamps are excluded with a reason. |
| High | Bare Windows record numbers could collide across channels, hosts and log generations. A generic document ID could also collide across indices. | Native Windows identity requires a resolved host, channel, record number, and occurrence time. Indexed source-event identity requires both the event index and its document ID. The Wazuh received-log ID is a separate fallback namespace. |
| High | Short hostnames, stripped domains, and caller identities could combine unrelated activity. Grouping by entities first split contradictory copies of the same event into separate timelines. | Use explicit host evidence and target principal scope. Group by source-scoped log identity first. Hold incomplete or contradictory groups outside the timeline and keep their supporting records. |
| Medium | A Windows-looking number alone could classify non-Windows input. Malformed outcomes, source IPs, and incompatible values could be silently accepted. | Require structured context, treat explicit conflicts as unresolved, and use synthetic regression cases covering malformed fields, non-authentication activity, and cross-finding disagreement. |

Windows logon audit events describe activity on the destination machine. Kerberos ticket events are recorded by the domain controller and can describe another stage of the same interaction. Wazuh finding IDs, received-log IDs, and attempt identities therefore have different meanings. [Microsoft logon audit documentation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/basic-audit-logon-events) · [Microsoft Kerberos service ticket event](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769) · [Wazuh findings fields](https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/wcs-field-reference/findings-fields.html)

## Extraction and timeline contract

- [`auth_events.py`](../backend/app/services/auth_events.py) reads structured raw fields. A Windows integration with a compatible logon code can supply the outcome. An explicit authentication category or supported action can identify related records. An outcome on its own, alert title, and free text do not qualify. The returned outcome describes a log record.
- Destination scope comes from an explicit `host.id` or an agreed reported FQDN. Collector labels do not establish the destination. Short names on their own are unresolved. Short names and FQDNs are never joined by suffix matching. Windows accounts require a structured target name with domain or qualified principal. Local account spellings remain under the destination-host scope. Linux names retain case, and the `user.name` fallback is limited to the SSH/system authentication integrations. The service does not infer aliases across NetBIOS, DNS domains, UPNs, or local account spellings.
- Occurrence time comes from `event.start` or a structured native Windows creation timestamp. Wazuh `@timestamp` and the stored normalized timestamp represent receipt time for this feed. Missing occurrence time stays unplaced. The reader queries at most `max_alerts + 1` rows in source-scoped finding-key order using SQLite's existing unique index, avoids loading `raw_document`, and disables query autoflush. A result marked `truncated` only covers the bounded subset. Candidate order does not imply event chronology. [Wazuh timestamp semantics](https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html)
- [`auth_timeline.py`](../backend/app/services/auth_timeline.py) keeps origin and source isolated, groups recognized evidence by underlying log identity, and then assigns host, client, principal, and platform scopes. It keeps event time and classification disagreement visible. Within timelines, it orders by exact occurrence time and breaks ties by local alert ID. Entries link to every contributing alert and finding. Missing identity leaves a finding isolated. No attempt count is inferred from the number of events, rows, or entries.

## Operational field compatibility — read-only review

The review used all 40 stored operational findings from the [December 31 live acceptance trial](wazuh-live-acceptance.md). The isolated SQLite database was opened with URI `mode=ro` and `PRAGMA query_only=ON`. The review ran the source-scoped reader, extractor, and timeline builder, then emitted only aggregates. The file digest matched before and after. The extraction counts below are per finding unless stated otherwise.

| Measure | Result |
|---|---:|
| Operational findings reviewed | 40 |
| Recognized authentication-related findings | 17 |
| Recognized with all three entities resolved | 7 |
| Recognized with at least one unresolved entity | 10 |
| Recognized records with an explicit field conflict | 0 |
| Underlying event groups among recognized findings | 17 |
| Underlying groups supported by multiple findings in this sample | 0 |
| Timeline entries | 7 |
| Reliably countable authentication attempts | 0 established |
| Findings outside the supported authentication classification | 23 |
| Unresolved recognized findings or findings outside the supported classification | 33 |

All 17 recognized findings supplied occurrence time and an underlying event key. All 17 occurrence times also fell within the historical trial's receipt bounds. Among those 17 findings, destination scope was unresolved for eight, client IP was missing for five, and target account was unresolved for two. Those field categories overlap. The exact-window query returned seven timeline entries without hitting the cap. SQLite's query plan used the existing source-scoped index for candidate ordering without a temporary sort. The set is a one-window field-coverage check. It supplies no labels for detection quality and no independent ground truth for unique authentication attempts. Duplicate and conflict behavior was checked with synthetic tests.

## Verification and next approval

From `backend`, run `python -B -m unittest discover -q`, `python -B test_normalizer.py`, `python -B -m pip check`, and `python -B -m app.wazuh --help` with the project virtual environment and temporary test stores. The synthetic fixtures exercise contract behavior, including collation, source isolation, record-number reuse, out-of-window conflicts, exact bounds, and the absence of threshold-eligible entries.

All 69 backend tests passed on the review working tree at `19c72ef`, including 16 correlation tests. All four normalization fixtures, the dependency check, and CLI help also passed. Starlette still reports the existing TestClient transport deprecation.

This foundation is ready for further mapping and evaluator design. Before implementing deterministic attempt-based rules, define a source-specific attempt key or a verified terminal-event policy, then validate it with labeled multi-record, retry, and delayed-delivery sequences. Until there is an occurrence-time index or a validated lateness bound, a capped source scan cannot certify completeness for a requested window. Different representations of one log may remain separate when they do not provide the same identity basis. Keep rules disabled for incomplete coverage and unverified mappings.

## Independent authentication classification review

Reviewed uncommitted changes on `refactor/engineering-quality` over `43de256`.

| Severity | Confirmed defect | Correction |
|---|---|---|
| High | The XML parser accepted ambiguous namespaces, silently picked duplicate values, and truncated identity fields. | Cap UTF-8 input at 64 KiB, depth at 16, elements at 256, named-data slots at 64, and consumed field values at 512 characters. Reject ambiguous structure, wrong namespaces, DTDs, and malformed values. No unbounded or external XML input is resolved. [Python XML parser documentation](https://docs.python.org/3.12/library/pyexpat.html) |
| High | A normalized event code could override contradictory XML. Receipt-derived or rounded occurrence values could split one record or conceal a disagreement. | Compare both code sources. Use native occurrence time in Windows record identity. Reconcile exact millisecond truncation only. Use explicit underlying-event aliases to group copies and hold conflicting native keys outside the timeline. |
| High | A domain alias could collapse unrelated UPN and NetBIOS names. | Remove inferred aliases. Preserve qualified names, host scope, and validated SIDs. Keep unresolved or conflicting identities out of grouped primary records. |
| High | Linux action labels and PAM substrings could promote unrelated records or attribute an actor UID to the target. | Require original message structure and cross-check normalized evidence. Keep PAM companion records separate and exclude lifecycle forms. PID and port remain context without an attempt pairing. |
| Medium | Counters could be mistaken for distinct attempt totals, and grouped records could hide a role or process disagreement. | Expose primary **record** counters, keep role and mechanism conflicts ambiguous, and retain the supporting findings. Threshold eligibility remains disabled. |

The [authentication validation record](authentication-validation.md) separates reported lab counts, checked behavior, and remaining prerequisites. Six reported Windows submissions yielded seven failure records. Five reported SSH failures yielded ten Wazuh findings. The offline tests exercise a synthetic seven-record Windows sequence and a synthetic SSH/password/PAM sequence. They do not reconstruct or label the operator's data.

**Offline verification:** 83 backend tests passed, including 30 correlation tests. All four normalizer fixtures and dependency checks passed. The existing Starlette TestClient deprecation warning remains. Both rules stay deferred until attempt identity and occurrence-window coverage have been validated.

## Independent identity-resolution review

Reviewed the worktree over `e70e557` on `refactor/engineering-quality`.

- **High — collection provenance.** The draft defaulted to direct collection and treated absent forwarding markers as sufficient. Mapping now requires an explicit direct-route assertion and corroboration from the source-scoped Wazuh enrollment, agent hostname, reported hostname, original syslog header, collection location, and queue. Forwarding or conflicting host evidence blocks the mapped scope. A local journal can still contain relayed records. Approval must cover the actual endpoint and collection route for the period under review. [Wazuh field semantics](https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html)
- **High — identity collision.** Mapped devices have a separate namespace. Duplicate canonical labels across enrollments or contradictory bindings within a source scope fail closed. An explicit `host.id` must match the mapping's independently supplied expected ID to use that mapping. An unrelated source does not inherit a mapping.
- **High — account equivalence.** A `-` domain placeholder can accompany an otherwise exact, qualified UPN. A null target SID is recorded and supplies no verified alias. A UPN-to-NetBIOS alias requires an explicit source-scoped per-account assertion and a matching non-null target SID in the finding. Conflicting SIDs, actual domain values outside the verified alias, many-to-one alias collisions, and unqualified targets remain unresolved. [Microsoft account naming properties](https://learn.microsoft.com/en-us/windows/win32/ad/naming-properties)

The [isolated revalidation](authentication-validation.md#isolated-identity-revalidation) records the LAB results. No Windows account alias was used. Primary record classifications carry zero threshold eligibility.

### Required occurrence-coverage contract for future rules

1. Pin the origin, source, query identity, approved streams and device/account mapping version. Count distinct qualifying primary **log records**, after underlying-event deduplication, and label the match in those units. The Windows exercise yielded extra native records per submission. The SSH exercise supplies no one-to-one PAM pairing. Neither establishes rates of human attempts.
2. Establish a consistent local snapshot of the receipt data and its coverage. A completed upper checkpoint alone does not prove the lower receipt boundary was included, every stream was represented, or a late-indexed finding was visible to that PIT. An evaluator needs known coverage at both bounds and an explicit policy for overlapping polls, upstream gaps, and late or missing records.
3. To evaluate `[start_utc, end_utc)` by occurrence, define and validate how clock skew and delivery delay translate it to a wider receipt interval, or establish another source-backed completeness guarantee. Wait through the validated lateness horizon, require a complete non-truncated local scan for the relevant scope, and apply exact occurrence bounds. If that guarantee is unavailable, abstain. Even then, completeness is relative to the approved observable feed, since endpoint logging and forwarding can miss activity.
4. Hold unresolved or conflicting records outside eligible evidence and abstain where missing evidence can change a scoped decision. For a failure-then-success sequence, require a verified common host/account scope and strict occurrence-time ordering. Do not use finding ID or insertion order to decide succession at an equal timestamp.

These requirements are a proposed contract. The bounded reader and receipt checkpoint do not enforce it. Operational rule activation remains disabled.

## Milestone 2 — Initial pure Linux SSH rule evaluator

Added [auth_rules.py](../backend/app/services/auth_rules.py) and [test_auth_rules.py](../backend/test_auth_rules.py) on `refactor/engineering-quality` over `7a0c044`:

- **Scope:** Validated Linux SSH password primary records only (`auth_role == "primary_attempt"`, `platform == "linux"`, `mechanism in {"linux_ssh_password", None}`). Excludes Windows threshold evaluation, PAM companions, duplicate findings, and lifecycle events.
- **Occurrence coverage (`OccurrenceCoverage`):** Fails closed unless explicit occurrence bounds, receipt bounds, completed ingestion checkpoint, `window_in_progress=False`, `scan_truncated=False`, and an explicitly validated `lateness_horizon_seconds` covering `receipt_end >= occurrence_end + lateness_horizon` are provided. Never invents a production lateness horizon.
- **Operational guard:** Operational evaluation is disabled by default (`allow_operational=False`).
- **Rules:**
  - `CORR-001`: ≥ 5 distinct primary Linux SSH password failure records within a rolling 300s window (exact integer nanosecond arithmetic).
  - `CORR-002`: Qualifying `CORR-001` sequence followed **strictly after** by 1 distinct primary password success within 300s of the last qualifying failure (a preceding success never qualifies).
- **Output:** Deterministic `RuleEvaluationResult` with `coverage_status="complete_ingested_findings_only"`, `endpoint_telemetry_completeness="unknown_not_guaranteed"`, supporting alert/finding IDs, abstention reasons, and explicit non-compromise caveat.
- **Verification (December 31, 2026):** `.\.venv\Scripts\python.exe -B -m unittest discover -v` → **97/97 passed** in 3.809s (8 new tests in `test_auth_rules.py`); `test_normalizer.py` → **4/4 passed**; `pip check` → clean.

## Milestones 3–6 — Hardening, Persistence, API & UI (December 31, 2026)

Committed locally on `refactor/engineering-quality` (`2d8120c`, `f058e39`, `f2d252c`):

- **Hardened evaluator ([auth_rules.py](../backend/app/services/auth_rules.py)):** Strictly requires `mechanism == "linux_ssh_password"` (rejects `mechanism=None`), emits deterministic `match_id` (`case:<sha256>`) and `rule_version="1"`, enforces receipt bounds against supporting events, emits non-overlapping maximal failure bursts, and keeps `allow_operational=False`.
- **Evaluation & benchmark ([evaluate_auth_rules.py](../backend/evaluate_auth_rules.py)):** 12 labeled synthetic scenarios (`tp=5`, `fp=0`, `fn=0`, precision/recall `1.0`, `4/4` abstentions) and multi-size latency timings logged in [benchmarks.md](benchmarks.md). Read-only inspection of the isolated 136-finding database (`mode=ro`, `PRAGMA query_only=ON`) returned `rule_status="abstained"`, `matches=0`, reasons `('operational_evaluation_disabled', 'missing_ingestion_checkpoint', 'unvalidated_lateness_horizon', 'unresolved_or_conflicting_evidence')`.
- **Persistent correlation cases (SQLite schema v7):** Added `CorrelationCase` ([models.py](../backend/app/models.py)), idempotent v6→v7 migration ([migrations.py](../backend/app/migrations.py)), and atomic replay-safe `persist_rule_matches()` ([correlation_cases.py](../backend/app/services/correlation_cases.py)) that never overwrites analyst dispositions/notes. Kept strictly separate from AI `investigations`.
- **API & React UI:** Added bounded paginated `GET /api/correlation-cases`, `GET /api/correlation-cases/{case_id}`, and `PATCH /api/correlation-cases/{case_id}/review` ([correlations.py](../backend/app/routers/correlations.py)), plus the `/correlations` dashboard page ([Correlations.tsx](../frontend/src/pages/Correlations.tsx)) displaying chronological primary/companion evidence, coverage limitations, origin badges, and non-compromise caveats.

## Consolidated release audit over `7d23154`

| Severity | Issue | Correction |
|---|---|---|
| High | A greedy failure burst could consume failures after a valid earlier success. Adding corroborating findings could change an existing case key. | Rule v2 uses rolling threshold crossings and finds the latest qualifying sequence strictly before each success. Each episode emits one failure match and at most one follow-up match. Keys use the applicable rule parameters and underlying events. Existing v1 cases and their reviews are retained as historical results. |
| High | Caller-supplied coverage could omit the lower receipt boundary, and the evaluator's flag could permit operational processing. | Keep evaluation and new persistence synthetic-only. Require both receipt checkpoints as explicit synthetic inputs, check source and scan bounds where recorded, and validate exact original receipt timestamps and observed lateness for qualifying records. This remains a caller-supplied synthetic coverage contract. |
| High | Persisted or stale case references could return records from another source. A review response could be applied to a different selection. | Validate stored references before persistence, restrict detail joins by provenance and v2 reference pairs, and mark unavailable evidence. Clear detail on selection or page changes, cancel obsolete requests, and apply review results only to the saved case. |
| Medium | API filters and IDs had weak validation, review bodies could be unbounded, and omitted notes could erase data. A companion search could silently omit older records. | Validate IDs and filter values, bound review bodies, preserve omitted notes, stream bounded evidence reads, deduplicate companions by explicit references, and disclose a capped companion search. |
| Medium | The v6 upgrade could accept a pre-existing incompatible case table. Coverage, receipt and connector labels could overstate what was observed. | Validate the v7 table and uniqueness before advancing the version. Label declared coverage and distinguish finding and occurrence timestamps, saved connector checkpoints, and unavailable status. |

The review tested migration rollback, replay and review preservation, provenance checks, bounded review and detail responses, rolling boundaries, and operational abstention. The UI verification used lint, type checks, existing frontend unit tests, and a production build. Browser interaction tests for the case page remain open. Short-lived read errors and legacy v1 provenance remain subject to the local deployment model. The companion search is a bounded, on-read context lookup and cannot certify completeness.

Proceed with separately approved **synthetic-only AI design and evaluation**. Keep operational evaluation gated until there is source-attested occurrence coverage and a validated lateness policy, along with an approved replay and activation procedure. Shared deployment still needs API authentication and case/evidence authorization. The application currently exposes case reading and review, with no automatic or API-triggered evaluator.
