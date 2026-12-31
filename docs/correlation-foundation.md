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
