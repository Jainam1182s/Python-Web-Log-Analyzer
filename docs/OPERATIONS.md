# Running the SOC lab

## Choose one runtime

For a laptop demo use the Python command in the README with the project virtual environment. SQLite handles the feed, saved scans and reviews. No database service is required. The Windows picker works only on a loopback desktop.

**Existing Debian PostgreSQL 16 volume?** Read [the migration steps](#existing-postgresql-volumes) before rebuilding.

For the PostgreSQL deployment install Docker with Compose. From the repository, create a private, ignored `.env` containing `DB_ADMIN_PASSWORD` and `ANALYST_PASSWORD` with distinct random values. For a fresh checkout, this Python command generates both without printing them or overwriting an existing file.

```powershell
python -c "import secrets; open('.env','x').writelines(k+'='+secrets.token_hex(24)+chr(10) for k in ('DB_ADMIN_PASSWORD','ANALYST_PASSWORD'))"
docker compose up --build --wait
Get-Content samples/sample.jsonl | docker compose exec -T dashboard python collector.py
```

Visit http://127.0.0.1:8501 and select **Operational → Live monitoring → Log Collector**. Stop any standalone dashboard using that port first. Use `docker compose down` to stop while retaining the volumes. Preserve credentials with the database. Changing the environment file alone does not rotate an initialized role's password.

The database has no published port. The non-admin role owns its application schema and can create scan schemas. Docker's workspace volume is separate from the host. The isolated shop exercise requires a host Python session for the browser to reach it. Use the collector in Compose.

For a dedicated existing PostgreSQL database configure `SOC_DATABASE_URL` in the server environment or set `SOC_POSTGRES=1` with libpq settings. Use a dedicated application role with its own writable schema and database CREATE privilege, a trusted search path and encrypted transport for remote deployments. Set the same configuration for the collector and dashboard. A configured connection failure stops database work. No automatic copy or failover occurs. Previously saved SQLite scans can still be opened from the same local data directory.

## Connect your website

The dashboard is for one trusted operator. Use the loopback launch in the README. Start with **Demonstration → Training shop** for a completely local exercise. To use a real website you need both control of a public HTTPS domain and permission to read its logs.

1. Choose **Operational → Data sources → Website → Connect Website**, enter the HTTPS homepage and select **Continue**.
2. Download the verification file. Publish it unchanged at the displayed address under `/.well-known/web-log-analyzer.txt` and keep it there. Select **Verify website**. This requires a public IPv4 address, a valid HTTPS certificate on port 443 and no redirects.
3. On the loopback Windows desktop choose **On this computer → Choose file and start monitoring**. Pick one sanitized, actively written access log or supported JSON Lines file. A URL alone cannot provide server logs. Visit your site and check for new events. Existing lines are skipped at setup. For a separate server or container see the agent instructions below.

Keep one private dashboard process running. After the first browser visit, closing the tab is fine. Launch with `python dashboard.py` for automatic recovery even before a browser opens. The usual Streamlit command restores connections on first page load. No Windows startup task is installed. The app checks ownership before resuming, polls the file every second and runs default detection on the most recent 10,000 events when data changes. Review counts are in memory. Use a saved scan for complete coverage during heavy traffic.

Keep the ignored data directory private. It stores the public proof, source path, checkpoint and key digest. Disconnect removes the connection and invalidates its key. Saved events and checkpoints remain. A missing proof stops collection until ownership is restored and rechecked. Temporary network failures pause ingestion after two minutes. To replace a source or rotate a key, disconnect and repeat setup.

### Forward logs from a separate agent

Choose **Start receiver and create key**. Copy the private key once into a secure store and hide it before presenting. Never publish it. Keep the agent running separately. For a same-machine agent open a second PowerShell terminal with the project environment active. For remote delivery configure the private HTTPS endpoint described below first.

```powershell
$env:SOC_AGENT_KEY = (Get-Credential -UserName agent -Message 'Enter agent key as password').GetNetworkCredential().Password
python agent.py https://shop.example "C:\logs\access.log"
```

Replace both example values. The agent starts at the end of a new file, then checks for appended lines each second. To practice, use `python agent.py https://shop.example samples/sample.jsonl --once` with your verified host. This sends the sample into the site's feed, so use a training site. After stopping with Ctrl+C, run `Remove-Item Env:SOC_AGENT_KEY` in that terminal.

For another machine, run the agent with the same Python dependencies on the log host and use a managed private HTTPS reverse proxy to the loopback receiver or an authenticated encrypted tunnel. Set SOC_RECEIVER to the HTTPS origin without a path for a proxy. Do not expose the dashboard or raw HTTP receiver publicly. Restrict proxy access to your agent and enforce request and rate limits. No remote proxy is provided. In Compose, the receiver is inside the dashboard container. Run the agent there with a read-only log mount or use the standalone launch.

**Data flow** — The monitor checks the proof and then the homepage each minute. Status, time to response headers, certificate days remaining and missing header names describe availability and configuration only. Check logs separately. The agent forwards normalized lines, without URL queries, in batches of at most 100. Use sanitized input, because account names and paths can still be sensitive. Missing MFA or audit fields limit the available rules.

**Recovery** — Checkpoints in data/agent track each file and endpoint. Only one agent should follow a given source. A retry of the same delivery is deduplicated. Truncation and replaced files are detected on polling, but rapid rotations, incomplete writes, skipped invalid lines and downtime can cause gaps. Keep original logs. Delivery is not guaranteed. A configured database outage does not silently fall back to another store.

**API** — Connected sites activate FastAPI on 127.0.0.1 port 8765. GET /health reports service status. The routes below require the site's bearer key. Possession allows reads as well as writes. Protect it accordingly.

| Route | Purpose |
| --- | --- |
| POST /v1/sites/{host}/events | Newline-delimited normalized records, 512 KiB maximum, X-Delivery-ID of 64 lowercase hex digits |
| GET /v1/sites/{host}/status | Latest health sample |
| GET /v1/sites/{host}/findings | Recompute with the default five-minute window over the latest 10,000 arrivals |

The dashboard refreshes every three seconds while open. It can use different thresholds. Detection runs on dashboard refresh or an API query. There is no background alert dispatcher. Site batches are stored separately by verified host in site_batches, in the local reviews database or PostgreSQL. Reconnecting the same host reopens that history. Retention is manual. Do not reassign a domain across operators without isolating the database.

### Check the result

1. In **Live monitoring**, select the same source and **All loaded events**. Compare the newest event time with the last dashboard check. A healthy homepage alone cannot establish that event records are arriving.
2. Verify that the writer appended a complete line after setup. Check the source clock, cursor progress and rejected records. The live fragment refreshes about every three seconds while the session is active.
3. Compare the normalized asset before comparing scores. Website ingestion assigns the host and standard criticality. A critical source label can produce a higher score in local file analysis.
4. For counts without forwarding the underlying records, use the [private agent](PRIVACY.md). For case assignment and ongoing processing, use the [Operations Console](TEAM.md).

## What gets stored

- Live records use the collector database or PostgreSQL live_events. The live view evaluates the last 10,000 arrivals on refresh. Choose a full saved scan for complete coverage.
- A scan uses an isolated PostgreSQL schema or SQLite file. Tables hold events, rejects, findings and the settings snapshot. PostgreSQL streams batches with COPY and commits the completed scan atomically. Plan for indexes, sorting, transaction logs and backups.
- Selecting Save review appends a timestamped decision, note, owner, rule and evidence digest to the workspace review table. History displays the last 30 entries for the selected finding and masking mode. Draft edits remain session-only. A False positive decision is feedback for manual tuning. It never suppresses future alerts automatically.
- Timeline entries relate overlapping windows with the same grouping field and entity. Inspect the actual matching events. A report covers the selected finding, and saved scan exports cover the current page of up to 100 events. The summary PDF includes at most eight evidence rows. To verify a JSON evidence array, hash the UTF-8 bytes of Python `json.dumps(report["context"], sort_keys=True, separators=(",",":"))` with SHA-256. The digest is a consistency check, not proof of origin.
- SQLite file retention only affects recognized local scans. PostgreSQL administrators must manage database backups and retention, including old scan schemas and reviews. Test restoration on a separate instance. Keep the dashboard on a private loopback interface even with an administrator key.

## Behavioral checks

The 16 core rules use a configurable rolling window. The 24 additional checks use [behavior.yaml](../behavior.yaml) and [behavior.py](../behavior.py). Restart after changing the policy. Re-run the tests and review the behavior of both positive and benign examples. Do not set a minimum above its history capacity. Dates and clock hours are UTC.

| IDs | Signal and minimum units |
|---|---|
| 17–18 | Distinct failed accounts on one asset across at least three IPs, or a success following a spread of failures from one IP. Neither establishes which credentials were tried. |
| 19–24 | New country after prior logins, implied km/h over at least 500 km, MFA challenge count, days since login, new privileged device after prior logins and reset followed by an IP/device change. Validate travel, VPN and administrative activity. |
| 25–29 | Upstream WAF category count or sensitive-read audit count. No payload scanning. A WAF signal can describe blocked activity. |
| 30–33 | Different denied paths, requests within one second, admin denials before a 2xx and devices sharing a session across IPs. Check proxies, crawlers and network changes. |
| 34–36 | API minute spike, invalid tokens and distinct denied resources. Compare the active minute with at least five earlier active minutes in the last hour. |
| 37–40 | Large response in bytes, exported record count, unusual UTC hour and different sensitive actions after a login. Verify authorized automation and account ownership. |

Historical comparisons use only earlier observations in the same scan or loaded live slice. Login history holds 64 successes per account. A new hour must be more than three hours from all observed hours. The transfer baseline holds up to 32 previous responses and requires at least five. API and download baselines use the greater of a median multiplier (3 or 5) and median plus six median absolute deviations. These are adjustable heuristics. Sparse input, incomplete coverage or prior abuse can bias them. Most rolling histories cap at 256 observations. The engine evicts least-recently-used state after 50,000 active keys. A burst shows threshold evidence and API examples retain recent requests. Memory, storage and processing time depend on event mix.

Risk is triage priority. Behavior checks add 10 for multiple IPs and 15 for a critical asset to the severity base, capped at 100. Confidence distinguishes individual indicators from multi-signal patterns. Neither is a probability. The incident timeline and ATT&CK mappings are investigation aids.

## Additional sanitized JSON Lines inputs

Use the timestamp and IP fields from the README. Include an account for identity, cloud and user-specific checks. Accept only pseudonyms for device, asset, resource and session_id. Provide an uppercase two-letter country and approximate geo as a latitude,longitude string only when authorized. IP address geolocation is not inferred. Use privileged true for administrative logins and criticality critical for important assets.

| source | Supported action or field |
|---|---|
| auth, identity, linux | failure, success, mfa, reset |
| windows | event_code 4624 or 4625 mapped to an authentication outcome |
| waf | sqli, xss, traversal, upload from trusted upstream verdicts |
| api, gateway | request, denied, invalid_token, download, export |
| cloud | role_change, sensitive_read, export, download |
| dns | query or blocked for contextual review, resource as a domain alias |

Use size for download bytes and records for export counts. These inputs are normalized JSON adapters. Convert raw EVTX, journal or vendor messages before import. Do not supply cookies, passwords, raw tokens or unrestricted request bodies.

## Validation

Run `python -m unittest discover` and `python -m tests.test_accuracy` for the synthetic checks. The [accuracy report](validation.md) covers all 40 checks. Run `python benchmark.py` for isolated SQLite measurements at 10K, 100K and 1M events. The behavior suite also verifies paged evidence on reordered files. Run `docker compose exec -T -e SOC_DB_TEST=1 dashboard python -m unittest tests.test_database` only on a disposable test deployment. This test writes synthetic data. Use `python large.py --demo 1000000` with the desired backend to benchmark an isolated scan. No benchmark dataset is distributed.

## Cloud audit exports

In Operational → Log Analysis select a JSONL file with one complete audit record per line. The same parser works in the collector and the batch scanner. For a small JSON array, a single event or a wrapper called Records, entries or value, run the following from the project directory. Use private paths outside the checkout.

```powershell
python cloud_events.py "D:\Logs\export.json" "D:\Logs\converted.jsonl"
```

The converter refuses to overwrite an existing output and limits wrapped input to 16 MiB. Ask the provider for JSON Lines for larger exports. Check the converted and skipped counts. JSON Lines records have the existing 64 KiB line limit.

| Export | Selected mappings |
|---|---|
| [AWS CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) | ConsoleLogin result, selected IAM policy attachments and group changes, access denials |
| [Google Cloud Audit Logs](https://cloud.google.com/logging/docs/audit/understanding-audit-logs) | AuditLog protoPayload, SetIamPolicy and permission denied code 7 |
| [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log-schema) | REST eventTimestamp schema, successful role assignment writes and deletes, selected failed permission checks |

Other recognized operations become API request context. An IP literal, supported actor and timezone-aware timestamp are required. Some service identities, redacted addresses and alternate schemas will be skipped. A role change can be legitimate. Confirm it in the source audit trail. Use a separate analysis per tenant. No cloud credentials or cloud API polling are needed.

Actor and resource fields use deterministic SHA-256 prefixes. Treat them as linkable pseudonyms. IP addresses and timestamps remain in the normalized records. Protect input, output and reports. The converter drops raw request bodies and arbitrary fields. Retain the original securely for investigations.

## Operational alerts

In Settings, choose High only or High and medium. Open Live monitoring or run an in-memory analysis. A notification counts matching findings on the first scan, then new matching IDs relative to the preceding snapshot. The same finding can reappear after leaving the window. Notifications are per session and stop when the dashboard closes. Batch and training runs have separate review screens.

Overview compares the last active minute to the prior 5–30 active minutes. It flags a count strictly above the largest of 20, three times the median, and the median plus six median absolute deviations. Gaps are excluded. A partial final minute can understate volume. This context has no effect on the 40 rule scores.

## Existing PostgreSQL volumes

The database build still runs PostgreSQL 16. The new Alpine image runs as UID 70. The previous Debian image used UID 999 and glibc locales. The startup guard rejects a volume with a different owner. Never change ownership to bypass it. Existing SQLite workspaces and databases managed outside Compose need no conversion.

For a deployment that used the original Compose database, schedule downtime and stop all writers. Keep the old database running for the dump. Retain its credentials, Compose settings, workspace and volume until the replacement has been verified. The commands below assume the standard single `soc` database with the built-in analyst role. Back up additional databases, roles or extensions separately.

1. From the existing deployment, use a private directory outside the repository. With the original container still running, run the following in PowerShell. Avoid redirecting binary output through Windows PowerShell.

```powershell
docker compose stop dashboard
docker compose exec -T db pg_dump -U postgres -d soc -Fc -f /tmp/soc.dump
docker compose exec -T db pg_restore --list /tmp/soc.dump
docker compose cp db:/tmp/soc.dump "$HOME/soc.dump"
docker compose down
```

2. Preserve the old database volume. In the updated checkout, set a new, unused database volume name in a private Compose override. Keep the same Compose project name and workspace. Merge this with any existing override. Use a unique backup filename if the example file already exists.

```yaml
volumes:
  database:
    name: analyzer-postgres16-fresh
```

3. Start only the new, empty database. Verify the mount name before restoring. The restore below replaces objects in the destination database, including the empty analyst schema created on first boot.

```powershell
docker compose up -d --build --wait db
docker inspect --format '{{json .Mounts}}' (docker compose ps -q db)
docker compose cp "$HOME/soc.dump" db:/tmp/soc.dump
docker compose exec -T db pg_restore --exit-on-error --single-transaction --clean --if-exists -U postgres -d soc /tmp/soc.dump
docker compose exec -T db psql -U postgres -d soc -c "ANALYZE"
docker compose up -d --build --wait
```

4. Compare row counts, saved investigations, sort order and reports with the previous system before resuming writers. Restore rebuilds indexes under the destination locale. For rollback before accepting new writes, stop the replacement and return to the previous Compose revision with the original volume. Do not use `down -v`.
