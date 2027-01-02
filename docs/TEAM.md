# Web Log Analyzer | Operations Console

The local Streamlit app opens **Operational**. GitHub Pages opens the product homepage. Its separate [demo](https://jainam1182s.github.io/Python-Web-Log-Analyzer/demo.html) uses simulated events only. Its handoff exercise saves training decisions in the current tab. Never put an access key or real evidence in the public exercise.

This optional deployment is a single-host pilot. Keep the existing analyst desktop on loopback. The separate team console handles incoming data and persistent reviews. The existing summary-sharing portal still uses its own OIDC and PostgreSQL setup. Neither the desktop's saved reviews nor its one-off file scans are silently copied to the team console.

See [managed users, optional Keycloak sign-in, web log collector keys and session revocation](ACCESS.md).

## Start privately in VS Code

For team deployment, first review [readiness and recovery](READINESS.md). Use PowerShell in the repository root with the project virtual environment active. Activate `.\.venv\Scripts\Activate.ps1` for a fresh checkout or `.\venv\Scripts\Activate.ps1` for an existing venv. Confirm that `python` points to that environment. Run the key tool once in a private terminal. Store the four new personal keys separately in a password manager. Never share a key between people. The final two lines are server settings. Back up the evidence key separately before ingesting anything.

```powershell
python ops_keys.py
```

In PowerShell, load those two settings without putting the values in your command history. Use just the values after the equals signs. These are process settings, so child processes started here inherit them.

```powershell
$env:WLA_USERS = Read-Host 'WLA_USERS JSON'
$env:WLA_EVIDENCE_KEY = Read-Host 'WLA_EVIDENCE_KEY'
$env:WLA_CONSOLE_URL = 'http://127.0.0.1:8080'
$env:WLA_IMPORT_LOCAL = '0'  # Set to 1 only to import approved local feeds.
$python = (Get-Command python -CommandType Application | Select-Object -First 1).Source
$worker = Start-Process $python -ArgumentList 'operations.py run' -WindowStyle Hidden -PassThru
$console = Start-Process $python -ArgumentList '-m uvicorn ops_api:app --host 127.0.0.1 --port 8080 --no-access-log' -WindowStyle Hidden -PassThru
& $python -m streamlit run app.py --server.address 127.0.0.1
```

Open [Operations Console](http://127.0.0.1:8080) and use your personal key. Streamlit started with WLA_USERS requires an admin key. Without it, the original private desktop remains single-user. Keep the desktop, API and secrets on a trusted machine. After stopping Streamlit with Ctrl+C, stop the two child processes with `$worker.Stop()` and `$console.Stop()` in that same shell. For automatic restart use the supervised deployment below.

## Phase 1 · Collection, processing, alerts and evidence

- Run one worker per journal. `python operations.py once` runs one batch. `run` drains the queue and sleeps five seconds when idle. Closing a tab leaves detection running while the host and worker stay on.
- WLA_IMPORT_LOCAL=1 reads the existing collector and verified website deliveries, starting with retained records. Match the desktop PostgreSQL settings when using PostgreSQL. Keep import off for a standalone tenant. The existing website receiver still needs its original verification service running. Independent senders can use the team API directly.
- The SQLite WAL journal stores normalized records and checkpoints in the same transaction. It also commits alerts and the detection cursor together. Do not reset upstream IDs, replace upstream databases or expire unprocessed source rows. An ID gap is a warning, not proof of loss. Monitor queue depth.
- Each pass reads up to 1,000 new records. Five-minute UTC buckets use up to 10,000 nearby rows plus the new rows, including earlier baseline context. Truncation is visible on the console. The detector selects strong matches, groups notifications by rule, entity and ending minute and keeps the first detail for that fingerprint. Heavy traffic or late arrivals can change recall. Use the existing large-file scanner for retrospective coverage.
- HMAC-SHA256 verifies normalized content and provenance on processing, search and backup. It cannot prove upstream authenticity, detect every deletion, encrypt the disk or protect a compromised host. Use disk encryption and separate immutable backups.

## Phase 2 · Access, recovery, health and checks

The console denies data access without a registered bearer key. WLA_USERS maps SHA-256 hex digests of randomly generated keys to pairs of role and unique alias. A viewer sees summary data and incident headings. Analysts also search evidence and change reviews. Admins manage policies and inspect the audit log. An agent can only submit. Rotate by replacing the relevant digest and restarting affected services. Never regenerate the evidence key for an existing database.

```powershell
& $python operations.py check
& $python operations.py backup D:\PrivateBackup\soc-backup.db
```

Use a fresh private destination. Stop writers for recovery, point WLA_HOME to an empty private directory, then run `python operations.py restore D:\PrivateBackup\soc-backup.db` with the original evidence key. Validate the restored instance before switching. Preserve the old copy. Quarantine any partial destination after a failed check. This backs up the operations journal only. Back up upstream databases, exports, keys and settings separately.

### Automatic journal backups

The continuous operations worker checks once a minute and takes the first verified snapshot on startup when due. Set WLA_BACKUP_HOURS to an integer from 1 through 8760, default 24. Set 0 to disable. Restart the worker after changes. The one-shot command and personal desktop do not run this scheduler. Run one continuous worker per journal.

The worker keeps seven automatically marked snapshots and leaves manual copies alone. It records the last successful copy and any failure in the admin console. Failed attempts retry after 15 minutes. Use **Database backup and recovery** to restore to a separate directory and verify counts. The journal and backups share local storage. Encrypt the volume, monitor free space, keep an independent off-host copy and protect the evidence key separately. Use [offline recovery](READINESS.md) for access records and separate configuration recovery.

### One-click journal backup and recovery

Sign in as an **admin** and expand **Database backup and recovery** above the incident queue. Use **Create backup** while the worker runs. The console saves an SQLite snapshot, checks database integrity and event signatures, and seals the complete file with the evidence key. Wait for the confirmation with the event, incident and review counts. The operation may take time for large journals.

Choose a timestamped backup and click **Restore to new copy**. The console checks the file seal before opening the copy, verifies its database and event integrity and shows counts and up to five recent incident IDs, priorities and states. Compare those with the expected snapshot. The live worker stays on its current journal. Actions and source IDs appear in **Recent audit history**. Only backups created by this console are selectable. No client submits a filesystem path or uploads a database.

- **Storage.** Paths are relative to WLA_HOME (default data/operations). Backups live under backups/ID with journal.db and journal.sig together. Recovery creates recovered/NEW-ID/journal.db. Treat these files as sensitive plaintext. Use protected encrypted storage. Save both backup files off-host and protect the original key separately. The journal excludes upstream databases, environment variables and external exports.
- **Retention.** Allow room for the copies and at least 64 MiB of additional headroom. The console allows one job per process. Administrators manage retention separately. Copies can outlive deleted cases. The disposable VS Code lab uses temporary storage and a new key per run.
- **Cutover.** Recovery stages an offline copy. Before activating it, stop services, preserve the current journal, check pending deliveries and source cursors for replay, and point both services to the new directory with the original key. For Compose, map that directory inside the persistent volume for both services. Verify health, permissions and evidence before restarting deliveries. Keep the old directory available for rollback. If the console cannot start, use the offline recovery procedure above with a trusted backup.
- **Public demo.** Under SOC Simulation, try **Backup and recovery**. Save a synthetic exercise, switch to another exercise and restore. This keeps one in-memory simulation including reviews, filters and replay position. Reloading discards it. The public page has no connection to an Operations journal.

The dashboard shows worker time, errors, queue depth, oldest queue wait and notification backlog. Rejected batches count invalid or oversized authenticated agent submissions. Cloud skips count unparseable records in successful polls. These cumulative counters start at installation of this update. Admins can check free disk space and the last new event for up to 20 origins, quietest first. Activity tracking starts with the next accepted event. Silence alone does not establish a disconnection. /health returns 503 for a stale or failing worker. CI checks the application and synthetic build. Review dependency and image advisories separately from passing functional tests.

## Phase 3 · Investigation and routing

1. Filter by state, open an incident, read its explanation and copy an account or IP into Evidence search. Combine exact matches on IP, account, device, source and origin with an inclusive UTC date range. Results use 50-row pages. The console sends filters in the request body to keep values out of URLs. Verify provenance before assignment or escalation.
2. Assign an alias, record the decision and save the status. Changes are audited. The console checks the review revision when saving or exporting. A conflict returns HTTP 409. Copy unsaved notes, refresh and reconcile the newer review. API clients should send the revision returned by /alerts. Legacy writes without a revision keep their old overwrite behavior. Sign-in followed within five minutes by a sensitive cloud or API action is a lead when both sources use the same account alias.
3. Admins can switch 40 checks on or off, tune the 16 core thresholds and preview the latest 50 records. Saving changes affects future worker batches only.
4. Optional worker variables WLA_SLACK, WLA_TEAMS and WLA_WEBHOOK accept trusted HTTPS endpoints. SMTP uses WLA_SMTP (host), WLA_USER, WLA_PASSWORD, WLA_FROM and WLA_TO over implicit TLS on port 465. Restart with the selected settings. New high-priority incidents queue only their number and a review prompt. Failed deliveries retry with backoff up to an hour. A crash after sending can cause a repeat. Test with a private sandbox first.

### Download a case report

Open an incident as an analyst or admin. Save any edits, reopen the incident and choose **Download PDF summary** or **Download evidence CSV**. The PDF shows all rows up to 12. For longer timelines it shows the first six and last six in chronological order. The CSV includes all related retained context rows and saved notes, with formula-like text prefixed by an apostrophe for spreadsheet safety. Treat both files as private. The browser saves them locally.

Reports use the same entity and the alert window plus five minutes on either side. The two-stage sign-in alert uses a five-minute lookback from the sensitive operation. The Critical sequence starts at the earliest threshold failure. Records are checked with the evidence key at export. Context can include unrelated activity or change after retention and late arrivals. Export stops on failed verification, no matching evidence or more than 5,000 rows. Use Evidence search for narrower review. Each successful generation records the actor, incident, format, row count and file SHA-256 in the audit history. Scheduled summaries remain separate.

The dashboard labels direct matches separately from context. Console exports reconstruct same-entity context from retained events. A console export can therefore include rows outside the rule trigger. The dashboard digest covers its JSON evidence array. The console audit digest covers the downloaded file bytes.

The public demo generates PDF, CSV and JSON in the browser using its synthetic exercise. Use fictional notes and aliases only.

## Phase 4 · Indicators, cloud and reporting

Add a vetted list of public IPs or lowercase domains in Detection policy. Enrichment is offline exact matching against IP or resource. No private lookup is sent to third parties. Hashed cloud resources cannot match plaintext domains.

Install optional packages in a separate collector environment with both requirements.txt and cloud-requirements.txt. Give each collector the same tenant journal and evidence key, one unique alias per source, and read-only provider credentials. Schedule the relevant command every five minutes without overlapping runs.

| Command | Credential and scope |
| --- | --- |
| `python ops_cloud.py aws west` | AWS default region and credentials with CloudTrail LookupEvents |
| `python ops_cloud.py azure subscription-a` | DefaultAzureCredential, AZURE_SUBSCRIPTION_ID and activity log read access |
| `python ops_cloud.py gcp project-a` | Application Default Credentials with a project and permission to list audit entries |

The first poll covers 20 minutes. Later calls overlap five minutes and catch up at most an hour per run. Pagination commits accepted pages before moving the time cursor. Provider IDs or normalized digests suppress replays during retention. Events missing required IP, identity or timestamp can be skipped. Check the audit counts. Longer delivery delays require backfill. No cloud accounts are provisioned.

On each new UTC day the worker saves counts by severity for the previous completed day, week and calendar month. Period keys suppress duplicates. These use alert creation time and available history. Missed periods are not backfilled. Existing detailed PDF and CSV reports remain on the desktop.

## Correlation, review targets and source health

1. **Correlate identity and cloud activity.** Three failed sign-ins by default in the five minutes before success, followed within five more minutes by an API or cloud export, sensitive read or role change, produce a Critical incident for the same account alias. The stages must advance in time. A subsequent success resets the sequence. The worker uses deduplicated records and the threshold and enable switch for *Success after failures*. This adds context to the existing 40 checks. Approval records and session details still need investigation.
2. **Prioritize the queue.** Filter by priority or select *Overdue only*. Open incidents are due 15, 60, 240 or 1440 minutes after creation for Critical, High, Medium and Low. Set WLA_REVIEW_CRITICAL, WLA_REVIEW_HIGH, WLA_REVIEW_MEDIUM and WLA_REVIEW_LOW in the console environment to change these. A change applies to existing open cases too. Leaving Open removes a case from the overdue count. Reopening keeps its original clock. These are triage reminders checked on refresh. They never change a case automatically.
3. **Review the evidence.** Select *View verified timeline* for the first 50 related records and up to 25 recent review changes. Evidence checks and the 5,000-record limit match exports. Review history starts with the first save after upgrade and keeps actor, owner, time and state without copying notes. It is removed when the case is purged. The history remains in the local journal and requires retained evidence to view here.
4. **Check collection.** Admins can expand *Storage and source activity*. WLA_QUIET_MINUTES defaults to 30. Quiet counts include previously seen sources with no new accepted event for that interval. A quiet feed may simply be idle. Compare expected traffic and source logs before assuming an outage.

Use whole minutes from 1 to 10080. Restart services after changing settings. Back up the journal before deployment. On first open the journal adds indexes and a review table without replacing existing cases. Rebuild and restart both worker and console together. The public lab uses fixed defaults and synthetic examples only.

## Phase 5 · Isolation, fleet intake and deployment

- Run **one separate instance per tenant** with unique storage, keys, network, source databases and hostname. Never share a WLA_HOME or import a shared feed across tenants. The default is data/operations. This design does not provide shared-host tenant administration.
- Give each server its own agent alias and key. POST an array of 1–100 supported JSON events to /ingest with Authorization Bearer and a stable event_id per event. The body limit is 512 KiB. Retry unchanged IDs. The origin is assigned by the server. Do not send raw secrets.
- The worker and policy preview count distinct accepted agent and cloud events even if they share a timestamp and identical normalized fields. A retry using the same ID and source counts once while the original is retained. Cloud events without IDs fall back to a content fingerprint. Identical collector or website imports without stable IDs can still merge. Preview examines the latest 50 evidence rows, so it can differ from the worker on larger windows.
- The following limited Sigma selection accepts one normalized mapping with case-insensitive scalar matching. See [web detection policy](DETECTION.md) for supported list values, modifiers and filters.

```yaml
title: Privilege review
logsource: {product: wla}
detection:
  selection:
    source: cloud
    action: role_change
  condition: selection
```

- Volume checks compare the latest active minute per account, device and service asset against at least five earlier active minutes in context. The explanation includes the median, median absolute deviation and threshold. These are investigative cues.
- Review history records changes, evidence searches, policy fingerprints and cloud imports. It is a local audit trail. Set WLA_KEEP_DAYS (default 90) for processed events, closed cases, audit and reports. Open incidents and pending notifications are retained. Source stores and backups have independent retention.
- Install the console from a compatible browser on HTTPS. Notifications require explicit permission and an open, running client. Mobile background suspension may interrupt polling. No closed-app Web Push or offline evidence storage is implemented.
- For a separate server, use `docker compose -p tenantname -f team.compose.yaml up -d --build` with a lowercase project name, SITE_HOST, WLA_USERS and WLA_EVIDENCE_KEY supplied privately. Caddy handles HTTPS on ports 80 and 443. Configure DNS, access restrictions, upstream rate limits, monitoring and backups first. Use dedicated hosts or separate ingress per tenant. Only agent intake is enabled by default. Pass any optional notification settings explicitly to the worker. Test restore and certificate renewal before admitting private logs.

Treat this as a pilot until you have validated your environment, throughput, data handling, recovery and access policies. Run `python release.py` for the synthetic release checks.
