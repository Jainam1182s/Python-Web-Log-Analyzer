# Web Log Analyzer

## Investigation experience

- Review edits appear immediately with a pending label. A failed save restores the prior heading and keeps the draft. Exports still require a confirmed revision.
- Slow requests show loading placeholders. Updated mobile layouts, stable content areas and reduced-motion support keep controls easier to follow.
- Empty queues and searches now suggest a next step. Demo reviews remain in the current tab.

## Console security and scheduled backups

- Enabled standalone request budgets, protected browser sessions with HttpOnly cookies and kept bearer sessions for programmatic clients.
- Added Argon2id verification for personal keys and restricted dynamic SQL identifiers.
- Added scheduled worker snapshots, bounded automatic retention, retry status and restore tests.

## Web investigations and pilot safeguards

- Added HTTP method and response checks, scoped Sigma filters, digest indicators, scheduled analytics and mapped external web alerts.
- Grouped identical rate-limit evidence, aligned report guidance and added role-specific console navigation.
- Added source setup guidance, a project installer, team session checks, migration tests and offline journal and access recovery.
- Added positive and negative HTTP cases, a concurrent ingestion rehearsal and [deployment gates](docs/READINESS.md).

## Managed console access and web log collection

- Added managed users, role changes, session revocation, intake-only web log collector keys and optional Keycloak login.
- Removed operating system telemetry, startup tools and device status reporting. The website forwarder now waits through short log rotation gaps.
- Retired four obsolete public storefront pages while retaining the local training shop. Removed a duplicate alert index.


## Product site and cross-platform evaluation

- Added a standalone homepage, source downloads, onboarding and security information. The interactive exercise now lives at demo.html.
- Grouped training and administration tools, added executive summaries and simplified theme selection.
- Added evaluation build tooling and read-only mobile companion sources. Public downloads remain source-only.


## Operations journal recovery

- Added admin-only backup and recovery, full-file verification, audit entries and a recovered incident preview. The active journal remains in place.
- Added an in-memory synthetic backup exercise to the public demonstration.

## SIEM investigation workflow

- Correlate failed logins, a successful sign-in and a sensitive action across identity and cloud sources. Try the synthetic exercise locally or in the public lab.
- Prioritize open incidents with configurable deadlines. Review verified evidence and recent changes before saving a decision.
- Check for quiet sources, protect against stale console edits and retain incident review metadata until case removal.

## Maintenance and verification

- Updated the OpenTelemetry log, metric and trace exporters in the Caddy build. Rebuild the edge image to apply the fixes.
- The Operations Console now counts distinct agent and cloud events that arrive with identical timestamps and details. The worker and rule preview use the same logic. Existing incident history stays intact.
- Detection controls now read saved workspace preferences directly. Tests check that the duplicate filter, time window and per-rule threshold survive navigation and reset together.
- Dashboard tests avoid restoring saved website connections. The API tests use the supported Starlette test client dependency.
- The guides distinguish detailed event forwarding, private summaries and the Operations Console. See [verification scope](docs/validation.md#verification-scope) for the two isolated database tests.

## Dashboard and detection features

- Operational opens locally. The public Demonstration uses synthetic data only and includes a narrated, seven-event identity walkthrough.
- Review priority, risk and suggested next steps in the alert queue. Filter by rule, entity or priority.
- Analyze selected AWS CloudTrail, Google Cloud Audit and Azure Activity exports through the existing log pipeline.
- Enable session notifications for new findings and inspect a median-based volume comparison in Overview.
- Give portal viewers aggregate counts only. Analysts retain access to per-agent summaries, and owners administer credentials.
- Run 87 labeled cases across 40 checks and reproduce three SQLite benchmarks. See [validation notes](docs/validation.md).

Existing inputs and saved scans remain supported. No database migration is required. Set the optional viewer role through the trusted identity provider. The dashboard remains a private, single-operator application. Review [deployment instructions](docs/OPERATIONS.md) before connecting private data.
