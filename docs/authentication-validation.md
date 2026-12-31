# Milestone 1B — Authentication evidence and validation

This milestone classifies authentication records for analyst timelines. The two deterministic detection rules remain unimplemented and every timeline entry is ineligible for thresholds. See the [foundation contract](correlation-foundation.md) for event grouping, exclusions, and search bounds.

## What the lab reported

| Operator exercise | Stored evidence reported | What the observation establishes |
|---|---|---|
| Six Windows credential submissions | Seven Windows failure records | Several records can correspond to the reported submissions. The evidence supplied for this review does not identify the extra record's cause or map every record to an action. A Type 3 record is network logon evidence and does not establish RDP. |
| Five SSH password failures | Ten Wazuh failure findings | Counting findings would overstate the operator's submissions in this exercise. A modeled mix of five OpenSSH password failures and five PAM companions reproduces the aggregate in synthetic tests. The review did not independently establish one-to-one pairing or a general 2× multiplier. |

These are operator-reported observations. The review used synthetic tests to exercise the classification and deduplication contract. It did not open operational databases or contact the Indexer. The earlier [live Wazuh acceptance](wazuh-live-acceptance.md) validated ingestion and replay in a separate window. Neither exercise establishes real-world detection accuracy.

## Implemented classifications

### Windows

- The limited XML parser reads `System` and named `EventData` fields. Duplicate fields, mixed or unexpected namespaces, DTDs, malformed values, and oversized structures invalidate the parsed evidence. Normalized fields remain available for context when the original is absent or unusable. Contradictions cannot promote a primary record.
- Native identity uses source, origin, destination, channel, record number, and native occurrence time. `ActivityID` supplies context. An indexed event reference or Wazuh received-log ID can link copies. A shared reference that claims different native records is held out of the timeline. Windows can reuse record numbers across channels, hosts and log generations.
- The implemented primary policy recognizes complete native Type 10 success records and Type 3 or Type 10 failure records. Type 3 success and other known types remain context. Missing or conflicting type remains ambiguous. Kerberos and NTLM validation, explicit-credential events, and privilege records never become primary through the Windows policy. Logoff records are excluded.
- Target account evidence distinguishes caller and target, keeps explicitly qualified UPN, `DOMAIN\name`, and local spellings separate, and preserves a validated target SID as additional scope. A null SID supplies no identity. Different SIDs do not share a timeline merely because names match. A verified mapping of domain names alone cannot establish that a UPN local part and a `sAMAccountName` identify the same person. Cross-style alias support requires separately verified per-account evidence; the service does not guess it. [Microsoft account naming properties](https://learn.microsoft.com/en-us/windows/win32/ad/naming-properties) · [Microsoft event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) · [Microsoft event 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)

### Linux

- A primary record requires a complete `Accepted password` or `Failed password` OpenSSH message, including case-sensitive target, remote IP and port, and recognizable SSH process evidence. Recognized forms include bare payloads with SSH process or integration context and a limited set of syslog headers. A structured Wazuh outcome or action alone can describe context. The parser cross-checks supplied process, PID, source, target, port and outcome when available.
- `pam_unix` SSH authentication failures are companion records. Original `user=` supplies the target when present. UID, effective UID, remote username, and caller fields supply no target identity. PAM and SSH records can appear together by shared timeline entities. The implementation does not pair them by nearest time, PID, or port. A process or connection can handle multiple password submissions.
- Logout, sudo, PAM session and SSH connection lifecycle messages are excluded. Public-key and other mechanisms remain outside the primary password policy. The parser handles the documented subset of formats exercised by tests. Other journal wrappers or decoder variants may remain ambiguous or contextual. [OpenSSH authentication logging](https://github.com/openssh/openssh-portable/blob/master/auth.c) · [Linux-PAM authentication logging](https://github.com/linux-pam/linux-pam/blob/master/modules/pam_unix/support.c)

## Timestamp and coverage limits

Wazuh `@timestamp` represents receipt time. Classification uses `event.start` or a native occurrence timestamp. A millisecond-form `event.start` can support a more precise native timestamp only when it matches that timestamp's exact millisecond prefix. Values outside that prefix and disagreements between native sources stay unresolved. Windows native record identity uses native time. [Wazuh receipt and occurrence semantics](https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/how-wazuh-uses-wcs-fields.html)

The bounded SQLite scan restricts source and origin, then applies exact occurrence bounds. A truncated result cannot certify completeness. The ingestion checkpoint covers a receipt-time window and cannot certify occurrence-time coverage, even when the scan finishes. Delayed forwarding, clock skew, missing source records, and backlog all affect coverage. A primary record counter describes distinct log-event groups that meet the classification contract.

## Gate for an evaluator

Before approving rules, validate one source-specific terminal-record or attempt-identity policy with operator-labeled sequences. Include retries within one connection, one action with multiple records, independent actions with overlapping context, unequal Wazuh finding multiplicity, and delayed receipt. Preserve sanitized counts and field paths only. An evaluator needs evidence that the candidate set covers the occurrence window, a stable attempt mapping, and explicit abstention on conflicts or incomplete scope. Future live checks require separate approval and an isolated database.

## Isolated identity revalidation

The independent review ran the worktree based on `e70e557` over the existing isolated authentication database for the December 31, 2026 receipt window `[16:20, 16:53)` UTC. SQLite was opened with `mode=ro` and `query_only`. All 136 findings were unique and operational, their preserved source copies matched, and the checkpoint was complete. SQLite integrity passed and foreign-key checks found zero violations before and after. The database digest matched.

The run used one in-memory mapping for the known monitored Linux endpoint and one source. All 31 inspected system-auth rows agreed on the endpoint hostname across the enrolled Wazuh agent, normalized evidence, and original syslog header. They also agreed on the `journald` collection location and log-collector queue. These are affirmative route checks within the lab scope. The stored evidence cannot independently certify the historical absence of local journal relaying. No account alias was configured.

| Scenario | Expected | Actual |
|---|---|---|
| LAB-01 | One primary RDP success | One primary Windows Type 10 success with the nominated native identity. |
| LAB-02 | One primary SSH password success | One primary Linux success with the scoped device mapping. |
| LAB-03 | Eight distinct primary Windows failures including calibration | Eight primary records with distinct native identities. A shared ActivityID did not collapse them. They shared one exact UPN scope, had null target SIDs, and did not join the LAB-01 success scope. |
| LAB-04 | Five primary failures, two primary successes, and five PAM companions | All 12 entries in one scope. The first success preceded the five password failures and interleaved companions. The second success followed the last failure. No one-to-one PAM pairing was inferred. |
| Lifecycle and privilege | Zero primary records | Seven connection, two logoff, and four sudo records were excluded. Explicit-credential, privilege, and ticket/credential-validation records stayed contextual or excluded. |

The bounded scan read all 136 rows without truncation and classified 62 as authentication-related. It returned 50 entries across 12 timelines with zero threshold-eligible entries. Twelve contextual Windows successes were excluded for incomplete entities. All 12 had an unresolved client IP, and two also had unresolved accounts. No explicit identity conflicts appeared in the sample. Both the normal reader and reversed-input evaluation returned identical results. See the [coverage contract](correlation-foundation.md#required-occurrence-coverage-contract-for-future-rules) for the remaining gate.
