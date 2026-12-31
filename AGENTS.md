
# Sentinel AI — Engineering Instructions

## Project Purpose

Build a professional AI-assisted Security Operations
Center (SOC) application focused on:

- Security event analysis
- AI-assisted alert triage
- Incident investigation
- Security telemetry visualization
- Security automation
- Analyst decision support

This is an independent engineering portfolio project
demonstrating cybersecurity engineering, software
engineering, AI integration, and DevSecOps.

Sentinel AI complements the Sentinel enterprise
security lab but is separate from Network Monitor.

Prioritize engineering quality, security, reliability,
and technical depth over feature quantity.

## Developer Preferences

- Implement approved changes directly in the workspace.
- Explain architectural decisions and engineering tradeoffs.
- Focus on why solutions are chosen rather than explaining
  every line of code.
- Inspect existing implementations before making changes.
- Treat the live repository as the source of truth.
- Preserve working functionality.
- Avoid unnecessary rewrites and dependencies.
- Work through one engineering milestone at a time.
- Report assumptions, limitations, and verification results.
- Do not exaggerate project capabilities.
- Do not commit or push without explicit approval.
- Obtain approval before substantial architectural changes.

## Development Environment

- Windows
- PowerShell
- VS Code
- Python
- Git and GitHub
- Node.js and npm
- Use npm.cmd if PowerShell blocks npm.ps1.
- Never weaken Windows security policies.

Previously discussed application technologies:

- FastAPI
- React
- TypeScript
- SQLite
- Ollama
- Wazuh

Verify the actual implementation before assuming
these technologies are fully integrated.

Repository:
https://github.com/davianc17/sentinel-ai

Related infrastructure repository:
https://github.com/davianc17/enterprise-security-lab

## Enterprise Home Lab Context

The Sentinel enterprise lab is managed separately
by the developer using VMware and PowerShell.

Last known infrastructure:

- DC-01: Windows Server 2025 domain controller
- WS-01: Windows 11 domain workstation
- UB-01: Ubuntu Server
- Isolated Active Directory test domain
- Departmental organizational units and security groups
- Workstation security baseline Group Policy
- Self-hosted Wazuh 5.0.0 all-in-one documented on SIEM-01
  (Ubuntu Server 24.04 LTS), with manager, indexer, and dashboard
- Isolated CorpLab interface for endpoint traffic and VMware NAT interface
  for updates and host dashboard access
- Previously documented active Wazuh agents on three endpoints

Verify current infrastructure and agent status
before relying on these details.

Sentinel AI should complement this environment by
consuming authorized security telemetry and assisting
with analysis and investigation.

Do not independently modify VMware configuration,
domain policies, virtual machines, or Wazuh deployment.

The developer will handle infrastructure changes
and lab-side prerequisites separately.

## Current Project Status

Audit baseline: December 29, 2026. Local `main` was at `26164a6`
with no tracked changes and matched the local `origin/main` reference.
`AGENTS.md` was untracked. The remote and enterprise lab were not queried.

- Implemented at baseline: FastAPI/SQLAlchemy, SQLite alert and investigation
  persistence, manual Wazuh JSON import, React/TypeScript SOC views, local
  Ollama integration with schema validation, and Markdown report export.
- Partial at baseline: manual ingestion supported one export shape and used
  global event IDs. Asset views were inferred from imported alerts. Alerts had
  an initial status and investigations recorded AI runs. There was no analyst
  disposition, source provenance, or cross-event case workflow.
- Simulated at baseline: the four committed sample findings were synthetic.
  The application loaded imported data and had no live Wazuh connection.
- Missing at baseline: SQLite migration support, API import limits, stable
  pagination, efficient dashboard aggregates, application access control, CI,
  and a shared deployment configuration.
- Audit verification: normalization passed 4/4, existing environment passed
  `pip check`, frontend ESLint and both TypeScript checks passed, and direct
  router smoke checks passed against in-memory SQLite with mocked inference.
  The original HTTP test attempt stalled during Windows asyncio startup.
- Audit priorities: retain evidence provenance before adding a feed, constrain
  untrusted request sizes and provider destinations, improve query shape and
  migration safety, and establish repeatable tests.

See **Verified Progress** for implementation and verification after the audit.

## Architectural Principles

### Backend

Maintain clear separation between:

- API endpoints
- Telemetry ingestion
- Event normalization
- Database operations
- Security analysis
- AI model integration
- Configuration
- Business logic

Avoid unnecessarily coupling the application
to a single AI model or telemetry provider.

Use validated request and response structures.

Handle errors, timeouts, unavailable services,
and malformed input explicitly.

### AI Integration

AI should assist security analysts rather than
replace deterministic security controls.

AI-generated analysis should distinguish:

- Observed evidence
- Inferred explanations
- Potential security implications
- Uncertainty
- Recommended investigation steps

Never fabricate security indicators or evidence.

Use structured model outputs where practical.

Validate model responses before displaying or
persisting them.

Treat logs and security events as untrusted input.
Account for prompt injection embedded in telemetry.

Do not automatically execute AI-generated commands
or remediation recommendations.

Prefer local inference where appropriate, but
evaluate performance, accuracy, and reliability.

### Security Telemetry

Preserve original event identifiers, timestamps,
severity, source, and relevant evidence.

Clearly distinguish simulated and live telemetry.

Where appropriate, implement:

- Event normalization
- Deduplication
- Incremental ingestion
- Pagination
- Retry handling
- Event correlation
- Historical analysis

Prefer read-only, least-privilege Wazuh integration.

Verify the available Wazuh APIs and deployment
configuration before implementing integrations.

### Frontend

Maintain a professional SOC dashboard design
that is visually distinct from Network Monitor.

Prioritize:

- Clear security event presentation
- Efficient analyst workflows
- Meaningful severity indicators
- Investigation context
- Evidence-backed AI analysis
- Responsive layouts
- Accessible interfaces
- Loading and error states
- Clear indicators of stale or unavailable data

Avoid decorative features that do not improve
security analysis or usability.

## Approved Engineering Roadmap

### Milestone 1: Repository Audit (Complete)

- Inventory the repository and Git state.
- Distinguish implemented, partial, synthetic, and missing functionality.
- Review architecture, trust boundaries, reliability, and deployment readiness.
- Use the verified audit to prioritize the next milestone.

### Milestone 2: Reliable Manual Telemetry Ingestion (Complete)

- Preserve legacy alerts, raw evidence, IDs, and investigation history with a
  backward-compatible SQLite migration tested against isolated databases.
- Normalize and preserve timestamps and severity. Give findings an explicit
  synthetic, operational, or unknown origin and a stable source key.
- Enforce import limits and atomic source-scoped deduplication.
- Add server-side filters, stable alert pagination, and dashboard aggregates.
- Verify the HTTP workflow, migrations, and frontend checks. Add minimal CI.
- Keep new AI analysis limited to synthetic data and loopback inference.

### Milestone 3: Read-Only Wazuh Ingestion (Bounded Live Trial Accepted)

- Confirm SIEM-01's installed versions, reachable indexer HTTPS listener,
  certificate trust, approved findings streams, and scoped read permissions
  with the developer before configuring any live connector.
- Introduce a read-only connector with verified TLS, least-privilege credentials,
  bounded pages, replay-safe checkpoints, retry backoff, and source freshness.
- Validate against mocked responses and sanitized exports. Obtain separate
  approval for live checks. Lab infrastructure remains developer-managed.
- The December 31 operator trial met the bounded ingestion and replay
  criteria on Wazuh 5.0.0 / OpenSearch 3.6.0. See the
  [live acceptance record](docs/wazuh-live-acceptance.md) for verified scope.

### Milestone 4: SOC Investigation and AI Quality (4B/4C Verified Offline)

- Add analyst disposition and notes. Validate a narrow correlation workflow
  such as a same-account authentication timeline before expanding case scope.
- Limit the evidence sent to inference, link claims to observed fields, and
  validate evidence references before storing assessments.
- Evaluate benign, suspicious, ambiguous, and untrusted-input scenarios.
  Record unsupported claims, uncertainty handling, schema failures, and latency.
- Keep operational telemetry out of AI inference unless explicitly approved
  after the evidence and privacy controls are in place.

### Milestone 5: Shared Deployment and Release

- Enforce authentication, authorization, evidence access auditing, retention,
  and operational safeguards before any shared or remote deployment.
- Document a reproducible serving setup, backup and restore, and local security
  assumptions. Use containers only where helpful.
- Publish a sanitized portfolio walkthrough and measured ingestion and AI
  evaluation results. Maintain CI throughout the remaining milestones.

Do not begin subsequent milestones automatically.

## Security and Privacy

- Only access authorized systems and telemetry.
- Never commit credentials, API tokens, private keys,
  environment files, or sensitive security logs.
- Never expose real security telemetry unnecessarily.
- Do not send raw security logs to external AI
  providers without explicit approval.
- Use least-privilege service accounts.
- Do not disable TLS verification.
- Keep development services local by default.
- Never bypass security controls for convenience.
- Never reset live databases for testing.
- Do not automatically isolate hosts, block accounts,
  or modify firewall rules.
- Require explicit approval for live security tests
  and infrastructure changes.

## Development Workflow

For substantial changes:

1. Inspect relevant files and Git status.
2. Explain the current implementation.
3. Propose an architecture and implementation plan.
4. Identify security implications and tradeoffs.
5. Obtain approval.
6. Implement the approved changes.
7. Run appropriate validation.
8. Review the resulting Git diff.
9. Summarize changes, results, and limitations.
10. Recommend a descriptive commit message.

Discover actual build and test commands from the
repository rather than assuming a directory layout.

Never claim a test passed unless it was actually run.

## Progress Tracking

This file is canonical for project instructions, architectural decisions,
verified progress, and the roadmap. The Gemini CLI entry file imports it.

At the start of a session, read [docs/handoff.md](docs/handoff.md) and
compare its snapshot with the current Git status. Update the handoff after
each milestone and before switching coding agents. Leave the next agent
enough local context to resume without chat history. Keep quantitative
engineering results in [docs/benchmarks.md](docs/benchmarks.md).

After each completed milestone, update this file with:

- Dated, verified implementation progress
- Architectural decisions
- Verification commands and results
- Known limitations
- Remaining roadmap
- Recommended next milestone

Preserve the existing engineering instructions
and development preferences.

Distinguish verified functionality from planned
features and untested assumptions.

## Engineering Benchmarks and Metrics

Maintain [docs/benchmarks.md](docs/benchmarks.md) as the permanent,
central record for verified engineering measurements. Update it after
each relevant milestone. Preserve dated historical entries when adding
new results, corrections, or a revised methodology.

- Track relevant performance, scalability, reliability, security controls,
  automated testing, and optimizations. Choose metrics that measure the
  behavior the milestone actually changes.
- For each result, record the measurement date, commit or working-tree
  state, component, method, exact reproduction command, environment,
  dataset size, sample size, warmups, measured runs, and limitations.
- Record comparable baseline and improved values with absolute and
  percentage changes when available. Identify reconstructed baselines.
  Record missing baselines explicitly and avoid unsupported comparisons.
- Add reproducible scripts for repeatable benchmarks where appropriate.
  Prefer multiple measured runs, report spread alongside a representative
  statistic, and explain possible measurement error. Keep inputs and timing
  boundaries comparable across revisions.
- When a milestone changes API or ingestion behavior, measure relevant
  endpoint latency and ingestion throughput across synthetic dataset sizes.
  Record median and p95 latency where appropriate and exercise concurrent
  duplicate submissions. Limit benchmarks to engineering decisions and
  meaningful changes.
- Use synthetic or approved sanitized data and isolated stores. Keep private
  telemetry, credentials, infrastructure details, and identifying data out
  of published benchmark artifacts. Obtain separate approval for live tests
  as required by the security and privacy rules.
- Label earlier reported results separately from independently reproduced
  measurements. Never invent values or generalize controlled results to
  untested workloads. Link the strongest verified results from the README
  and keep scoped, evidence-backed resume phrasing in the benchmark record.

## Verified Progress

### December 29, 2026 — Milestones 1 and 2

- Completed the repository audit and implemented reliable manual ingestion.
  SQLite schema version 1 retains alert and investigation IDs, existing raw
  evidence, and established history. Existing records become unknown-origin
  entries in the `manual` namespace, with no inferred import date. A migration
  failure rolls back the schema and keeps the prior data available.
- New findings preserve original evidence and the export envelope when
  available. The importer records the source key, declared origin, and import
  time, and normalizes event time to UTC and severity to a named band. It
  accepts up to 10 MiB and 500 documents per JSON batch. Accepted rows share
  one transaction, with an atomic SQLite conflict check on origin, source key,
  and event ID. Invalid documents receive per-document errors.
- The alert browser uses server filters and a UTC timestamp/alert ID cursor.
  The dashboard uses database aggregates and a bounded recent list. The
  legacy alert list remains available for current consumers. Import, alert
  detail, and report export display provenance using the existing UI.
- New inference requires synthetic origin and a loopback Ollama IP. Saved
  investigations are still available for all origins. The origin label is
  assigned by the operator and depends on correct classification.
- Verification from `backend`: `python -m unittest discover -v` passed 9
  isolated SQLite migration and HTTP tests, `python test_normalizer.py` passed
  4/4 synthetic fixtures, and `python -m pip check` passed. Tests include
  overlapping imports, migration and write rollback, streamed request limits,
  paging and filters, dashboard counts, and blocked non-synthetic analysis.
- The earlier HTTP stall reproduced without the application. Both Windows
  asyncio event-loop policies stalled in the socket-pair setup under the
  restricted execution sandbox. The normal TestClient suite passed outside
  that sandbox without a new dependency. Starlette still emits a TestClient
  transport deprecation warning.
- Verification from `frontend`: `npm.cmd run lint`, separate no-emit checks
  for `tsconfig.app.json` and `tsconfig.node.json`, and `npm.cmd run build`
  passed with Node 26. Vite warned that the main JavaScript chunk exceeds
  500 kB. The GitHub Actions workflow covers both stacks and awaits its first
  hosted run.
- The existing local database was left untouched. Its migration runs on
  application startup. Back up `backend/data` after stopping the app and
  before the first upgraded startup. No live Wazuh connection, Ollama call,
  operational telemetry transmission, or infrastructure change was needed.

### Known Limitations and Next Milestone

- The supported input is the documented Wazuh finding export shape. Manual
  import still depends on the operator reusing the right source key and
  explicitly distinguishing synthetic and operational data.
- Assets and the investigation index still use existing bulk-read paths.
  The alert cursor orders records deterministically but does not represent
  a fixed snapshot during imports.
- The local application still lacks authentication and production deployment
  configuration. Semantic AI evaluation with a real local model remains open.
- At this checkpoint, the Milestone 3 connector was verified with mocks.
  The December 31 entry records the subsequent operator-run live trial.
  Further live checks require separate approval.

### December 29, 2026 — API Benchmark and Wazuh Discovery

- Preserved the dashboard benchmark and added a separate synthetic ASGI
  baseline for dashboard and alert-page latency, 100-finding batch throughput,
  and four-way duplicate contention. All 60 measured races produced one
  insert and three duplicates. See [benchmarks](docs/benchmarks.md).
- Confirmed the public Wazuh Cloud access model. The project-specific API
  entitlement, index or export shape, and read scope remain unconfirmed.
  Connector implementation and its paging, checkpoint, retry, and freshness
  acceptance checks remain pending. No lab or Cloud environment was accessed.

### Self-hosted Wazuh connector verification

The companion repository's `documentation/siem-deployment.md` and
`architecture/network-design.md` describe SIEM-01 as a self-hosted
Wazuh 5.0.0 all-in-one. This supersedes the deployment assumption in the
earlier Cloud discovery note. This review used repository documentation and
public references only.

Manually verify these items before any live connector configuration:

- Installed Wazuh and underlying indexer/OpenSearch versions. Confirm the
  indexer's HTTPS listener, actual port (Wazuh defaults to TCP 9200), bind
  interface, and the runtime host's approved private route and firewall
  scope. Host dashboard access via NAT does not establish indexer access.
  Confirm the TLS certificate SAN for the intended hostname or IP and the
  CA chain the client will trust. Keep certificate verification enabled.
  [Wazuh indexer API setup](https://documentation.wazuh.com/current/user-manual/indexer-api/getting-started.html)
- Exact approved findings data stream or alias and related backing indices.
  Wazuh 5 documents `wazuh-findings-v5-<category>`. Confirm the categories,
  rollover/retention, and source namespace. Confirm a sanitized hit shape
  with `_index`, `_id`, `_source`, and sort values. Verify a sortable
  timestamp's meaning and precision, any separate finding arrival time,
  and a stable tie-breaker. Distinguish finding identity from the triggering
  event ID so multiple detections of one event are preserved.
  [Wazuh findings schema](https://documentation.wazuh.com/current/user-manual/reference/wazuh-common-schema/wcs-field-reference/findings-fields.html)
- Dedicated indexer identity mapped to an index-scoped role. Start with
  `indices:data/read/search` on the approved targets. Verify only the
  additional scoped permissions needed by the final query. If PIT paging is
  selected, verify `indices:data/read/point_in_time/create` and
  `indices:data/read/point_in_time/delete` with access scoped to the stream
  and matching backing indices. No manager permissions, dashboard writes,
  document writes, broad wildcard data access, or administrator identity are
  required for the proposed findings-only path.
  [OpenSearch PIT permissions](https://docs.opensearch.org/latest/api-reference/search-apis/point-in-time-api/)

Mock-testable work can proceed independently:

- Validate opt-in HTTPS configuration, allowlisted targets, bounds, and
  non-secret diagnostics. Exercise request contracts with a mock transport.
- Parse search envelopes and preserve untouched evidence. Test multiple
  findings for one source event, repeated hits, index rollover with repeated
  document IDs, tied timestamps, and high-precision timestamps.
- Exercise bounded page traversal and page validation with fake cursors.
  Make checkpoint advancement atomic with local persistence. Test replay
  after a crash, malformed pages, partial shard failures, and late arrivals
  across an overlapping time window.
- Test retry behavior for timeouts, 429s, and transient 5xx responses. Fail
  promptly on authentication or permission errors. Track last successful
  poll separately from newest finding time and test freshness with a fake
  clock.

Keep adjusted detection comparison-only. Preserve historical benchmark
results and measured overhead. No connector or infrastructure change was
made during this review.

### December 29, 2026 — Milestone 3 offline connector implemented

- Added an explicit, one-shot Wazuh CLI with validated per-source JSON
  configuration and a local-only status command. The HTTPS client validates
  certificates and hostnames, disables redirects and environment proxies,
  restricts requests to the configured findings search, bounds page reads,
  and retries transient failures with bounded backoff. See the
  [connector reference](docs/wazuh-connector.md).
- SQLite schema v2 adds a checkpoint table while preserving alerts and
  investigations. Page inserts and cursor advancement commit together.
  Checkpoint revisions reject stale concurrent writers. Findings are
  operational and identified by source plus backing index and document ID.
- The connector uses bounded stateless search-after and overlapping windows.
  It retains exact cursor values, reports last completed search separately
  from newest finding time, and can resume after a restart. Manual import
  and existing AI restrictions are unchanged. Polling is never automatic.
- Verified 21 backend tests, including 12 mocked connector/configuration and
  migration cases, 4/4 normalization fixtures, `pip check`, CLI help,
  frontend ESLint, both TypeScript checks, and the production build.
  Checked that both agent import files contain `@./AGENTS.md`.
- Stop here pending approved live verification of self-hosted SIEM-01.
  Confirm the route, TLS chain, read scope, stream mappings, timestamp and
  unique tie-breaker, rollover, and expected late-arrival behavior. The real
  database and infrastructure were untouched. No credentials were requested.

### December 29, 2026 — Session close

- Milestone 3 offline work is complete. Live verification remains pending,
  and no subsequent milestone was started. The latest test results above
  remain current for the implementation. The closeout only updated handoff
  documentation and collected no new benchmark measurements.
- Reviewed the pending worktree at `26164a6`. No session-started development
  or test processes remained. The staged diff was empty and
  `git diff --check` passed. The secret-pattern candidates were environment
  variable access and synthetic test literals. The local environment file,
  database, dependency folders, and build outputs remain ignored.
- Resume from [docs/handoff.md](docs/handoff.md). Keep the existing worktree
  intact and obtain separate approval before any live connector validation,
  commit, or push.

### December 29, 2026 — Milestone 4 initial review slice

- Added validated analyst disposition and notes to alert review. Reviews are
  persisted transactionally, mark alerts reviewed, and remain separate from
  AI-generated assessments. Notes are limited to 10,000 characters and
  dispositions use an explicit allowlist.
- Added SQLite schema v3 migration coverage that is idempotent when review
  columns already exist. Existing alerts and investigations remain preserved.
- The review UI passed backend regression, lint, and a production build.

### December 29, 2026 — Milestone 4B/4C offline verification

- Assessment schema 2 stores the exact bounded evidence snapshot and model,
  prompt, projection, timestamp, and duration metadata in one investigation
  row. SQLite v4 adds nullable metadata and preserves legacy history.
- Observations select evidence IDs and display the saved source values.
  Inferences and hypotheses cite snapshot IDs and remain advisory. The
  server enforces schema, reference integrity, and uncertainty consistency
  before persistence. Semantic support for cited reasoning requires review.
- Mocked evaluation covers seven synthetic findings and negative responses,
  including fabricated citations, malformed output, provider errors, and
  timeout handling. Model reasoning quality and injection resistance require
  real-model evaluation. See [architecture](docs/architecture.md) and
  [benchmarks](docs/benchmarks.md).
- Verified 34 backend tests, all four normalization fixtures, `pip check`,
  frontend lint, both TypeScript checks, and the production build. Correlation
  remains deferred. Live Wazuh and real-model evaluation remain pending.

### December 29, 2026 — Milestone 4B/4C publication closeout

- The README documents the verified local workflows, the mocked Wazuh and
  AI paths, and the remaining deployment and real-model checks. The handoff
  records the published scope and verification commands.
- The Gemini CLI entry point continues to import these instructions.
- Final local verification passed all 34 backend tests, four normalization
  fixtures, `pip check`, frontend lint, both TypeScript checks, and the
  production build.
- Keep correlation deferred. Use a separately approved synthetic real-model
  evaluation to measure model behavior, and obtain separate approval for live
  indexer verification. Historical benchmarks remain in the benchmark record.

### December 30, 2026 — Wazuh live-preparation review

- Verified the OpenSearch 3.6 PIT request contract against published
  documentation. SQLite v6 keeps the PIT ID and its exact cursor with the
  unfinished window. Expired or released PITs restart the entire window.
  The lease can survive a budget exit, forced stop, or failed cleanup.
- Verified isolation and fixed-window replay with temporary SQLite and mock
  transport. The reviewed branch passed 53 backend tests, 4 normalization
  fixtures, dependency checks, CLI help, and all frontend regression and
  build checks. See the [review handoff](docs/handoff.md) and
  [operator procedure](docs/wazuh-connector.md).
- Operator-controlled live validation remains separately approved work.
  Confirm the deployed mappings, scope, and TLS identity first. No live
  indexer calls or existing database writes were performed in this review.

### December 31, 2026 — Bounded live Wazuh acceptance

- At `e5e8857`, the operator confirmed certificate-verified HTTPS through an
  SSH tunnel, search access to eight findings streams, and PIT creation
  across eight shards without a failed shard or permission changes.
- A single 40-finding fixed window completed in three bounded invocations.
  The replay produced 40 duplicates, zero new inserts, and the same exclusive
  boundary. The operator checked dashboard filtering, assets, and details.
  A separate read-only SQLite check confirmed 40 unique operational findings,
  three assets, checkpoint completion, nanosecond precision, and integrity.
- Live lease-loss recovery, rollover, late-arrival behavior, sustained load,
  and the full effective role scope remain open. Operational AI stays disabled.
  Current acceptance and next steps are recorded in the
  [acceptance record](docs/wazuh-live-acceptance.md) and [handoff](docs/handoff.md).
  The next development task is a separately approved deterministic correlation
  design using stored findings. No correlation code was added in this review.

### Consolidated correlation audit over `7d23154`

- Verified the synthetic Linux SSH evaluator, schema v7 persistence, case API,
  and dashboard integration. Hardened rolling windows, match identity, evidence
  scope, review writes, and the operational guard. Existing v1 cases and their
  reviews are preserved. See the [correlation audit](docs/correlation-foundation.md#consolidated-release-audit-over-7d23154).
- Keep operational evaluation and case creation disabled. Occurrence coverage,
  source authorization, and a controlled activation procedure remain open.
  Separately approved AI work remains synthetic-only. Use the
  [handoff](docs/handoff.md) for verification results and remaining gates.

### December 31, 2026 — Targeted v1.0 release audit

- Audited `e101f52..fe2db76` and fixed case assessment isolation, bounded
  projection and health responses, assessment write ordering, and Docker
  opt-in defaults. The v7-to-v8 migration and assessment writes have
  offline rollback coverage.
- Accepted the separate DNS preflight and connection lookup only for the
  documented local single-user trust model. Keep host Ollama disabled by
  default. See [deployment](docs/deployment.md) and [handoff](docs/handoff.md)
  for verification and residual limits. Shared deployment and operational
  correlation and AI remain outside the release scope.
