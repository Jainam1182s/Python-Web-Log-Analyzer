<a name="web-log-analyzer"></a>

# 📊 Web Log Analyzer

[![Dashboard checks](https://github.com/Jainam1182s/Python-Web-Log-Analyzer/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/Jainam1182s/Python-Web-Log-Analyzer/actions/workflows/check.yml)

![Python 3.11](https://img.shields.io/badge/Python-3.11-275D89?logo=python&logoColor=white) ![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-B63A46?logo=streamlit&logoColor=white) [![Shared storage: PostgreSQL](https://img.shields.io/badge/Shared%20storage-PostgreSQL-336791?logo=postgresql&logoColor=white)](docs/OPERATIONS.md) ![Local default: SQLite](https://img.shields.io/badge/Local%20default-SQLite-096D71?logo=sqlite&logoColor=white)

[Try the synthetic HTTP investigation](https://jainam1182s.github.io/Python-Web-Log-Analyzer/demo.html#http) · [Detection policy and alert integrations](docs/DETECTION.md)

[Team access and web log collection](docs/ACCESS.md) · [Background web log monitoring](docs/TEAM.md) · [Project updates](CHANGELOG.md) · [Cloud log setup](docs/OPERATIONS.md#cloud-audit-exports) · [Benchmark results](docs/validation.md)

[Product homepage](https://jainam1182s.github.io/Python-Web-Log-Analyzer/) · [Downloads](https://jainam1182s.github.io/Python-Web-Log-Analyzer/download.html) · [Desktop and mobile guide](docs/DISTRIBUTION.md)

**Trace a security alert back to the events that triggered it.** Investigate sign-ins, web requests and account activity, then export a PDF summary, a JSON investigation or CSV evidence.

[![Live demo](https://img.shields.io/badge/Live%20demo-087F70?style=flat&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0ibm9uZSIgc3Ryb2tlPSJ3aGl0ZSIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGQ9Ik01IDNMMjEgMTIgNSAyMVoiLz48L3N2Zz4%3D)](https://jainam1182s.github.io/Python-Web-Log-Analyzer/demo.html) [![Quick start](https://img.shields.io/badge/Quick%20start-334B68?style=flat&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0ibm9uZSIgc3Ryb2tlPSJ3aGl0ZSIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGQ9Ik0xNCAyTDMgMTRIMTBMOSAyMiAyMSA5SDEzWiIvPjwvc3ZnPg%3D%3D)](#run-locally) [![Detection rules](https://img.shields.io/badge/Detection%20rules-334B68?style=flat&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0ibm9uZSIgc3Ryb2tlPSJ3aGl0ZSIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGQ9Ik0xMiAyTDIxIDZWMTJRMjEgMTggMTIgMjJRMyAxOCAzIDEyVjZaIE04IDEyTDExIDE1IDE2IDkiLz48L3N2Zz4%3D)](#core-detection-rules) [![Input formats](https://img.shields.io/badge/Input%20formats-334B68?style=flat&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0ibm9uZSIgc3Ryb2tlPSJ3aGl0ZSIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGQ9Ik03IDNINFYyMUg3TTE3IDNIMjBWMjFIMTdNOSA5SDE1TTkgMTVIMTUiLz48L3N2Zz4%3D)](#input-formats) [![Testing](https://img.shields.io/badge/Testing-334B68?style=flat&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0ibm9uZSIgc3Ryb2tlPSJ3aGl0ZSIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGQ9Ik04IDNIMTZNMTAgM1YxMEwzIDIxSDIxTDE0IDEwVjNNNyAxNUgxNyIvPjwvc3ZnPg%3D%3D)](#test-and-deploy)

<a name="try-an-investigation"></a>

## 🔎 Try an investigation

**Three failed sign-ins, then a success.** Did someone mistype a password, or does the account need a closer look?

1. Choose **Play walkthrough** to follow an identity incident, or open **Dashboard → Mixed sample** in the [demo](https://jainam1182s.github.io/Python-Web-Log-Analyzer/demo.html).
2. Select **Success after failures**. Compare the timestamps and account identifiers across the four events.
3. Shorten the detection window to **one minute**. Which events still qualify? Use the timeline to explain why the result changed.

**Try backup and recovery.** In the demo, save a synthetic exercise under **Backup and recovery**, switch exercises and restore it in the same tab. In the [private Operations Console](docs/TEAM.md#one-click-journal-backup-and-recovery), administrators can create verified SQLite backups and restore them into separate server directories while monitoring continues.

**Try cross-source correlation.** Select **SOC Simulation → Failed sign-ins to export**. Follow one account through three failures, a successful sign-in and an 800-record export. Verify whether the user and export were authorized. The public lab shows a synthetic preview. The [Operations Console](docs/TEAM.md#correlation-review-targets-and-source-health) adds live correlation, review deadlines, verified timelines, conflict checks and source health for your private deployment.

| Choose a workspace | Data | What you can explore |
| --- | --- | --- |
| **Browser demo** | Generated records only | 16 core checks and a guided identity incident |
| **Local dashboard** | Authorized logs or sample data | 40 checks, live monitoring, large files and saved reviews |

> [!IMPORTANT]
> Keep private logs on a trusted computer. Use the local dashboard for real investigations and review [how data is stored](docs/PRIVACY.md) before importing files.

<a name="project-guides"></a>

## 📚 Project guides

[![Setup and monitoring](https://img.shields.io/badge/Setup%20and%20monitoring-285D75?style=flat&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0ibm9uZSIgc3Ryb2tlPSJ3aGl0ZSIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGQ9Ik0yIDRIMjJWMThIMlogTTggMjJIMTZNMTIgMThWMjJNNSAxMUg4TDEwIDcgMTQgMTUgMTYgMTFIMTkiLz48L3N2Zz4%3D)](docs/OPERATIONS.md) [![Privacy](https://img.shields.io/badge/Privacy-285D75?style=flat&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0ibm9uZSIgc3Ryb2tlPSJ3aGl0ZSIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGQ9Ik01IDEwSDE5VjIxSDVaIE04IDEwVjZBNCA0IDAgMCAxIDE2IDZWMTBNMTIgMTRWMTciLz48L3N2Zz4%3D)](docs/PRIVACY.md) [![Security](https://img.shields.io/badge/Security-285D75?style=flat&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0ibm9uZSIgc3Ryb2tlPSJ3aGl0ZSIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGQ9Ik0xMiAyTDIxIDZWMTJRMjEgMTggMTIgMjJRMyAxOCAzIDEyVjZaIE0xMiAzVjIxIi8%2BPC9zdmc%2B)](SECURITY.md) [![PostgreSQL](https://img.shields.io/badge/PostgreSQL-285D75?style=flat&logo=postgresql&logoColor=white)](docs/POSTGRESQL.md) [![Large files](https://img.shields.io/badge/Large%20files-334B68?style=flat&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0ibm9uZSIgc3Ryb2tlPSJ3aGl0ZSIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGQ9Ik0yIDZIMTBMMTMgOUgyMlYyMEgyWiBNMyAxMkgyMSIvPjwvc3ZnPg%3D%3D)](#large-files) [![Incident review](https://img.shields.io/badge/Incident%20review-334B68?style=flat&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0ibm9uZSIgc3Ryb2tlPSJ3aGl0ZSIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiIGQ9Ik0xNiAxNkwyMiAyMk0xOCAxMEE4IDggMCAxIDEgMiAxMEE4IDggMCAxIDEgMTggMTBNMTAgNlYxME0xMCAxNFYxNC4yIi8%2BPC9zdmc%2B)](#incident-review)

### Choose a workflow

| Goal | Entry point | What travels |
| --- | --- | --- |
| Try the project in a browser | [Synthetic demo](https://jainam1182s.github.io/Python-Web-Log-Analyzer/demo.html) | Generated examples only |
| Review an authorized file | Operational → Log Analysis | Local file access or upload to your private Streamlit instance |
| Monitor an authorized website | [Connect Website](docs/OPERATIONS.md#connect-your-website) | Health requests and a separately authorized event feed |
| Keep event details on the source computer | [Private agent](docs/PRIVACY.md) | Local detection with optional counts and rule IDs |
| Assign cases and export evidence | [Operations Console](docs/TEAM.md) | A separate, single-tenant incident journal |

### Find your way around the project

Start with [app.py](app.py) for the dashboard or [operations.py](operations.py) for the background worker. Follow one event from [normalization](events.py) through [detection](analyzer.py) to the [incident report](ops_reports.py).

| Folder | Purpose |
| --- | --- |
| [samples](samples/) | Small synthetic logs for practice |
| [web](web/) | Dashboard styles, Operations Console, sharing portal and public demo |
| [tests](tests/) | Detection accuracy, access controls, reports and regression checks |
| [docs](docs/) | Setup, privacy, PostgreSQL and validation guides |
| [database](database/) and [containers](containers/) | Database setup, container builds and HTTPS configuration |
| [tools](tools/) | Synthetic site builder and dependency checks |

Run commands from the repository root. The local `data/` directory holds private runtime files and stays outside Git.

### Follow a finding in the local dashboard

In **Demonstration → SOC Simulation**, run **Mixed sample**. Open **Alerts**, choose **High** and select **Success after failures**. The four matching events include a successful authentication after three failures. Confirm the sign-in with the account owner before classifying it. Open **Investigate** to check the evidence and save your decision in the incident timeline.

![Local alert queue with eight synthetic findings, risk scores and the selected sign-in check](docs/alerts.png)

[Download the synthetic investigation PDF](docs/sample-investigation.pdf) · [Review the 40-rule test results and benchmarks](docs/validation.md)

## How events reach a report

```mermaid
flowchart TD
    A[Authorized files] --> B[Parse and normalize]
    C[Website agent or collector] --> B
    B --> D[(Live event store)]
    B --> E[Apply duplicate and time-window settings]
    D --> E
    E --> F[Core and behavior checks]
    F --> G[Alert queue]
    G --> H[Investigate matching events]
    H --> I[PDF, JSON and CSV exports]
    H --> J[(Review history)]
    B --> K[(Large scan database)]
    K --> L[Batch detection and paged evidence]
    L --> I
    M[Synthetic browser exercises] --> N[Browser-only findings and reports]
```

The private dashboard uses SQLite by default. [Docker Compose with PostgreSQL](docs/OPERATIONS.md#choose-one-runtime) provides a separate deployment option. The public demo runs entirely in the browser.

<a name="run-locally"></a>

## 💻 Run locally

The dashboard opens in **Operational** with SQLite for live events, saved scans and reviews. Switch to **Demonstration** to practice without connecting a real source. For shared storage, follow the [PostgreSQL deployment guide](docs/OPERATIONS.md).

Use Python 3.11 and a virtual environment. In PowerShell:

```powershell
git clone https://github.com/Jainam1182s/Python-Web-Log-Analyzer.git
Set-Location Python-Web-Log-Analyzer
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1
```

**Temporary Pillow dependency.** The last stable Pillow release tested (13.0.0) predates [the ImageMath fix](https://github.com/python-pillow/Pillow/pull/10641). The install accepts the upstream 13.1 development build from the [Pillow nightly channel](https://pypi.anaconda.org/scientific-python-nightly-wheels/simple/pillow/) until 13.1.0 is available. Development wheels can change without a version bump. Use a clean environment or reinstall Pillow without the pip cache if you used a development wheel before the fix. Switch back to a stable pin after release and validation.

Run `python tools/check_dependencies.py` to check the installed Pillow and setuptools versions against OSV. This sends just the two public package names and versions. CI also audits dependencies, checks code and secrets, and lists all high and critical container findings. The analyzer image uses Wolfi with Python 3.11. CI requires OS and Python package coverage and blocks every high or critical finding, including advisories without a fix. The runtime scan covers the analyzer used by the dashboard, worker and console. PostgreSQL and Caddy have separate Docker builds and all-severity vulnerability checks. CI tests database persistence, HTTPS and access control. [Migrate existing Debian database volumes](docs/OPERATIONS.md#existing-postgresql-volumes) before switching to the Alpine build.

Open [the dashboard](http://127.0.0.1:8501) on this computer. Keep Streamlit on loopback for a single trusted operator.

| Workspace | Where to start |
| --- | --- |
| Operational | Use **Log Analysis** for files or **Data sources** to configure a website, private agent or collector. Open **Live monitoring** to follow incoming events. |
| Demonstration | Use **SOC Simulation** for generated cases, **Training shop** for local requests or **Large log lab** for batch exercises. |

**Alerts** and **Investigations** use the latest dashboard snapshot. **Reports** holds up to 20 recently opened findings per workspace in the current session. Large scans have a separate paged viewer. Choose **Save review** to retain a decision.

For monitoring without sending events off the log computer, use the [private agent](docs/PRIVACY.md). The [website wizard](docs/OPERATIONS.md#connect-your-website) verifies domain control and requires an authorized log source. A website URL alone cannot provide private logs.

<a name="make-your-own-logs"></a>

## 📝 Make your own logs

1. Launch the Python dashboard. Select **Demonstration → Training shop → Start local shop** and open **Visit the shop**.
2. Click **Journal**, **Pen** and **Cart**. Open **Retired item** for a real 404. The dashboard polls every three seconds. For a short exercise, turn off **Require two distinct paths for repeated 404s**, lower **Missing paths** to 2 and open the retired item twice within five minutes.
3. Review the finding and download its JSON investigation report with the threshold, recommended checks and nearby evidence. These requests demonstrate how ordinary broken links can trigger a finding.
4. Choose **Stop local shop** when finished. The shop binds to a random loopback port and accepts no credentials or orders. It stores normalized GET records in `data/storefront.sqlite3`, drops query strings and records unrecognized paths as `/unknown`. The shop runs until stopped or the Python process exits. Other local tabs share its state.

<a name="large-files"></a>

## 🗂️ Large files

**Your files** — On Windows, open **Log Analysis → Choose files on this computer**. Select up to ten closed, authorized UTF-8 Common, Combined or JSON Lines files (`.log`, `.txt`, `.jsonl`). Choose **Start analysis**. The native Windows dialog reads directly from disk without an upload limit or inbox copy. It requires Tk and a loopback-only server. Available disk space and memory still limit scan size.

**Other options** — Streamlit drag and drop buffers uploads (128 MiB total). The optional inbox accepts closed snapshots in `data/inbox/` when no files are selected.

- Selections up to 2 MiB, 10,000 lines and 8,192 bytes per line use in-memory analysis. Clear uploads when done.
- Larger selections and inbox files create database scans. For multiple files, line numbers follow the combined selection order. Clear the selection to access previous file scans. Re-run to apply new settings.

**Synthetic exercises**

1. Open **Demonstration → Large log lab** and select **Batch investigation** for 100,000 or 1,000,000 records.
2. Choose **Generate and analyze**. Watch the progress and inspect the new saved scan. To revisit an earlier run, choose **Saved batch exercises**, including custom sizes from the CLI.
3. Choose **Success after failures** in the exercise. Lines 4,999–5,000 are in one batch and lines 5,001–5,002 are in the next. Three failures and a success link to the same account. Verify the success independently before escalating.
4. Review matching source lines, add a decision and export before switching findings. JSON includes the current evidence page (up to 100 matches). PDF previews up to eight. The explorer can jump to a source line, including excluded copies. Rejected records have line numbers and reasons only.

From the project directory with the virtual environment active, run either command to prepare a saved scan without using the upload form. Refresh the dashboard afterwards.

```powershell
python large.py --demo 1000000
python large.py "C:\logs\access.log"
```

**How it scales** — [large.py](large.py) reads one line at a time, writes up to 5,000 lines per batch (earlier at 8 MiB of serialized values) and indexes events by source, time and investigation fields. After ingestion, each core rule reads matching events ordered by entity, UTC time and original line. The behavior checks use an additional chronological pass. The same rolling-window function powers both Python analysis paths. Boundaries between batches do not reset detection. Separate saved scans are independent.

**Event identity** — In saved scans, use an optional JSON `event_id` of up to 128 letters (ASCII), digits, dots, underscores, colons or hyphens. Duplicate checks include that ID and all normalized fields. Different IDs preserve otherwise identical attempts. The same ID with changed fields is retained. Without IDs, identical normalized events can collapse even when genuine. Disable deduplication to count every valid line.

**Limits** — The disk workflow bypasses upload limits. It requires space for the input, database, indexes and temporary sorting. Memory grows with the busiest single entity's active rule window. Lines over 65,536 bytes are drained and flagged. Compressed archives and arbitrary binary logs are unsupported. Use a stable snapshot. Live monitoring separately shows the latest 10,000 arrivals.

**Reproducible example** — The million-record exercise produces 1,000,000 valid records, one excluded repeat, two extra rejected lines and two findings with defaults. Workload and hardware affect throughput. The generator uses temporary input and keeps the resulting scan locally.

**Retention** — Each successful scan rotates to a new database in `data/runs/`. Scans persist by default. Adding `--keep-runs 5` to a scan command permanently removes older recognized scan databases beyond the newest five across all inputs, including exercises. Export what you need first. Original logs are untouched. Apply retention only when nobody else is using the scans.

<a name="stream-events-into-sqlite"></a>

## 📥 Stream events into SQLite

This example uses the local demo configuration. The PostgreSQL deployment stores live events in `live_events`.

Select **Operational → Live monitoring → Log Collector**. In a second PowerShell terminal, replace the example path with an authorized log file.

```powershell
Get-Content -LiteralPath 'C:\logs\access.log' -Tail 0 -Wait | .\.venv\Scripts\python.exe collector.py
```

Any producer can write newline-delimited records to standard input. It must flush each line for prompt delivery. Stop the pipeline with Ctrl+C. By default the collector commits each accepted event independently and reports rejected line numbers to stderr. A running dashboard reads the latest 10,000 arrivals in event-time order. Analysis runs when the dashboard refreshes. The collector does not send notifications.

For burst input, `collector.py --batch 500` commits every 500 valid events and at normal end of input. Partial batches wait and can be lost on interruption. Keep the default of one for immediate visibility. Optional `--keep-events 100000` permanently drops older collector rows on commit and allows SQLite to reuse space. The shop database is separate.

SQLite stores normalized records in `data/triage.sqlite3` across restarts. Each input is appended, so replaying a stream duplicates events. Plan disk retention and restrict database access. Use an isolated checkout for synthetic exercises. Avoid sharing this single-user dashboard on a network.

<a name="input-formats"></a>

## 📄 Input formats

- [Common and Combined logs](samples/sample.log) with an IP address, timestamp, HTTP request and status. The authenticated user field supplies an account when present. The optional Combined suffix is ignored.
- [JSON Lines](samples/sample.jsonl) with an ISO 8601 timestamp including a UTC offset, IP address and source. Map vendor-specific records into this schema before ingestion.

| Source | Required data beyond timestamp, IP and source | Optional context |
| --- | --- | --- |
| auth | account, action of failure, success, mfa or reset | session_id, device, country |
| waf | action of sqli, xss, traversal or upload | asset |
| api | action of request, denied, invalid_token, download or export | account, resource, size, records |
| cloud | action of role_change, export, sensitive_read or download | account, resource, records, size |
| dns | action of query or blocked | resource |
| firewall | action of deny or allow | account, session_id |
| app | action of error or ok | account, session_id |
| access | integer status and path in url | method, protocol, size, account, session_id |

```json
{"timestamp":"2026-10-10T09:00:00Z","source":"auth","ip":"192.0.2.42","account":"user-17","session_id":"case-7","action":"failure"}
```

Use consistent pseudonyms for accounts and sessions across sources. Never supply live session tokens. Query strings, fragments and unrecognized fields are excluded. Stored events retain identifiers. Masking is on by default for custom files. It replaces account, IP, session and path in the analysis view and its exports. HTTP status 0 represents a non-HTTP event in the local table.

<a name="check-detection-quality"></a>

## 🎯 Check detection quality

Choose **Repeated records**. It contains eight visits to one missing page and one failed login copied three times in total. In **Detection settings**, disable both filters to see two findings. Turn them back on to see nine analyzed events, two excluded copies and no findings.

- **Count identical events once** keeps the first copy within the current analysis batch. It compares all normalized fields including the UTC timestamp at millisecond precision. Query strings are already removed. Real requests may look identical, especially with second-resolution logs. Original files and SQLite rows are untouched.
- **Require two distinct paths for repeated 404s** only affects the Missing paths rule. Disable it to investigate a single targeted URL. Neither toggle changes other thresholds.

Run `python -m tests.test_accuracy` to compare precision, recall, F1 and false positives on 87 labeled synthetic cases across all 40 checks. Each example checks one named rule. Test cases include ambiguous activity and do not estimate real-world accuracy. CI also compares both detection engines.

<a name="core-detection-rules"></a>

## 📋 Core detection rules

Each rule uses an inclusive rolling five-minute window by default. Change the window from 1 to 60 minutes and adjust thresholds under Detection settings. Settings apply to the current session.

| Finding | Group | Default trigger |
| --- | --- | --- |
| Repeated denials | IP | 5 HTTP 401 or 403 responses |
| Missing paths | IP | 8 HTTP 404 responses across at least two paths by default |
| Server errors | Path | 3 HTTP 500, 502, 503 or 504 responses |
| Account failures | Account | 3 authentication failures |
| Success after failures | Account | 3 failures followed by an authentication success in the same window, resetting after each success |
| Firewall denials | IP | 4 denied events |
| Application errors | Session | 3 application errors |
| Session IP changes | Session | 2 distinct source IPs |
| Failures across accounts | IP | 5 distinct accounts with authentication failures |
| Missing path diversity | IP | 12 distinct paths returning 404 |
| Rate limits | IP | 4 responses with 429 |
| Request timeouts | Path | 5 responses with 408 |
| Oversized requests | IP | 3 responses with 413 |
| Unsupported methods | IP | 4 responses with 405 |
| Gateway disruption | Path | 4 responses with 502 or 504 |
| Repeated bad requests | IP | 8 responses with 400 |

<a name="incident-review"></a>

## 🕵️ Incident review

Try **Cross-account review**, select a finding, choose a status and add an analyst alias and notes. Download the PDF summary or JSON evidence before leaving. Choose **Save review** in the Python incident timeline for a persistent revision. The executive brief, CSV and evidence hash are available in the exports panel. Recalculating a window may select a different review. The browser resets reviews on dataset changes. Unsaved drafts are temporary. The PDF is an ASCII summary of up to eight related records. JSON includes the displayed evidence page on saved scans.

Core rule risk starts at 15, 40 or 70 for low, medium or high. Add 5 per unit above threshold up to 20, then 10 for multiple source IPs, capped at 100. This heuristic prioritizes review. Overlapping rules are possible. No probability or confirmed incident is implied.

Behavior checks use a separate ranking formula. High starts at 70 and Medium at 40. Multiple IPs add 10 and a critical asset adds 15, capped at 100. The website receiver sets standard criticality. A local source can preserve a critical label. See the [comparison](docs/validation.md#source-comparison).

ATT&CK hypotheses use [password guessing](https://attack.mitre.org/techniques/T1110/001/) for account failures, [password spraying](https://attack.mitre.org/techniques/T1110/003/) for failures across accounts and [valid accounts](https://attack.mitre.org/techniques/T1078/) for success after failures. Logs alone cannot confirm credential reuse, intent or compromise. See behavior.yaml for additional mappings.

Read [privacy and handling](docs/PRIVACY.md) and [security boundaries](SECURITY.md) before importing any file.

The analyzer returns the strongest qualifying window for each rule and entity, keeping the earliest tie. Unknown identifiers never form a shared group. Automatic investigation ranks findings, gathers nearby activity for the entity and its associated accounts or sessions, and recommends a verification step. Context extends one configured window on either side. Shared addresses, reused identifiers and normal network changes can create misleading links. An analyst makes the final decision.

<a name="test-and-deploy"></a>

## 🧪 Test and deploy

Use Python 3.11, Node.js and Git. Install requirements in a virtual environment. Check dependencies with `python -m pip check`. See [test coverage and database prerequisites](docs/validation.md#verification-scope). Run `python release.py` to execute the tests and build the allowlisted public site under `public-build/`. Open `public-build/demo.html` for the offline synthetic lab.

From a reviewed checkout with Git push access, `python release.py --publish` runs the same checks and pushes just the verified pages to the configured origin's gh-pages branch. GitHub Pages publishes from that branch. Changes to the synthetic samples require deliberate review of the fixture IDs in release.py. Never serve the source directory or include private archives in a build.
