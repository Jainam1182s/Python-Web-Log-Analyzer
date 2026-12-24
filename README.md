# Web Log Analyzer | Security monitoring and investigation

**[Open the interactive SOC lab](https://jainam1182s.github.io/Python-Web-Log-Analyzer/)** · [Rules](analyzer.py) · [Collector](collector.py) · [Test cases](test_upgrade.py)

Investigate HTTP errors, follow a sign-in across IP addresses and replay an hour of synthetic storefront traffic. The Streamlit application uses Python, Pandas and SQLite. The public lab runs in the browser.

| Mode | Python dashboard | Public browser lab |
| --- | --- | --- |
| Live monitoring | Start a local shop and watch its GET requests arrive in SQLite, or follow the existing collector | Send a real GET to one of four shop pages and see the HTTP response for this tab |
| SOC simulation | Generate six types of synthetic events, replay them by importing exported JSON Lines, or inspect the original samples | Select an exercise, choose **Generate new run** and review findings as the timeline advances |
| Historical replay | Synthetic storefront and optional local-only archives | [Replay simulated traffic](https://jainam1182s.github.io/Python-Web-Log-Analyzer/replay.html) |
| Custom analysis | Combine sanitized IPv4/IPv6 Common, Combined and JSON Lines logs | Process IPv4 Common, Combined or JSON Lines locally in the browser. Up to 2 MiB and 2,000 valid events |

Public live monitoring measures this browser's own requests to the GitHub Pages demo. It retains up to 100 responses in memory. It has no server log access. File contents stay in the browser. Reports can include identifiers and paths, so review exports before sharing.

### Make your own logs

1. Launch the Python dashboard below. Select **Live monitoring → Local shop → Start local shop** and open **Visit the shop**.
2. Click **Journal**, **Pen** and **Cart**. Open **Retired item** for a real 404. The dashboard polls every three seconds. For a short exercise, lower **Missing paths** to 2 and open the retired item twice within five minutes.
3. Review the finding and download its JSON investigation report with the threshold, recommended checks and nearby evidence. These requests demonstrate how ordinary broken links can trigger a finding.
4. Choose **Stop local shop** when finished. The shop binds to a random loopback port and accepts no credentials or orders. It stores normalized GET records in `data/storefront.sqlite3`, drops query strings and records unrecognized paths as `/unknown`. The shop runs until stopped or the Python process exits. Other local tabs share its state.

**SOC simulation** runs in memory. Choose normal browsing, a sign-in review, application errors, firewall denials or missing pages. Each new run replaces the exercise and uses generated identifiers. Use **Download synthetic JSON Lines** to try the same data in **Custom analysis**. These exercises generate records without sending requests to other systems.

## Replay a synthetic hour

Both dashboards use a generated storefront with a burst of errors. Choose **Historical replay** and **Peak errors** to compare the busiest error minute against the overall error share. All timestamps are UTC. Optional historical archives stay on the local machine. The public builder generates its own minute counts and never reads local archive files.

## Try the synthetic investigation in 60 seconds

1. Open the lab and select **Success after failures**. The highlighted events show three failures for `user-17` and an authentication success at 09:01:30 UTC. Verify who signed in using MFA and device records before concluding that the account was compromised.
2. Set the detection window to one minute. The first failure now falls outside the window and the finding disappears. Reset and replay to see when each rule first fires.
3. Select **Repeated denials**. Five HTTP 401s are followed by a 200. An HTTP response alone cannot establish the login outcome, and a shared IP cannot establish identity.

The default mixed exercise contains 34 synthetic records and eight findings. The public site has no connection to your SQLite database.

## Run locally

Use Python 3.11 and a virtual environment. In PowerShell:

```powershell
git clone https://github.com/Jainam1182s/Python-Web-Log-Analyzer.git
Set-Location Python-Web-Log-Analyzer
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1
```

Under **SOC simulation**, **Mixed sample** opens the full case and **Access sample** isolates the original 20 HTTP requests.

## Stream events into SQLite

In a second terminal in the project directory, pipe a line-oriented source to the collector. For a quick local exercise, run the following once in a fresh database and watch **Live monitoring → SQLite collector**:

```powershell
Get-Content sample.jsonl | ForEach-Object { $_; Start-Sleep -Seconds 1 } | .\.venv\Scripts\python.exe collector.py
```

For continuous input from an existing log, replace the example path with your log location:

```powershell
Get-Content -LiteralPath 'C:\logs\access.log' -Tail 0 -Wait | .\.venv\Scripts\python.exe collector.py
```

Any producer can write newline-delimited records to standard input. It must flush each line for prompt delivery. Stop the pipeline with Ctrl+C. The collector commits each accepted event independently and reports rejected line numbers to stderr. A running dashboard reads the latest 10,000 arrivals in event-time order. Analysis runs when the dashboard refreshes. The collector does not send notifications.

SQLite stores normalized records in `data/triage.sqlite3` across restarts. Each input is appended, so replaying a stream duplicates events. Plan disk retention and restrict database access. Use an isolated checkout for synthetic exercises. Avoid sharing this single-user dashboard on a network.

## Input formats

- [Common and Combined logs](sample.log) with an IP address, timestamp, HTTP request and status. The authenticated user field supplies an account when present. The optional Combined suffix is ignored.
- [JSON Lines](sample.jsonl) with an ISO 8601 timestamp including a UTC offset, IP address and source. Map vendor-specific records into this schema before ingestion.

| Source | Required data beyond timestamp, IP and source | Optional context |
| --- | --- | --- |
| auth | account, action of failure or success | session_id |
| firewall | action of deny or allow | account, session_id |
| app | action of error or ok | account, session_id |
| access | integer status and path in url | method, protocol, size, account, session_id |

```json
{"timestamp":"2026-10-10T09:00:00Z","source":"auth","ip":"192.0.2.42","account":"user-17","session_id":"case-7","action":"failure"}
```

Use consistent pseudonyms for accounts and sessions across sources. Never supply live session tokens. Query strings, fragments and unrecognized fields are excluded. Stored events retain identifiers. Masking is on by default for custom files. It replaces account, IP, session and path in the analysis view and its exports. HTTP status 0 represents a non-HTTP event in the local table.

## Detection rules

Each rule uses an inclusive rolling five-minute window by default. Change the window from 1 to 60 minutes and adjust thresholds under Rule thresholds. Settings apply to the current session.

| Finding | Group | Default trigger |
| --- | --- | --- |
| Repeated denials | IP | 5 HTTP 401 or 403 responses |
| Missing paths | IP | 8 HTTP 404 responses, including repeats |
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

## Incident review

Try **Cross-account review**, select a finding, choose a status and add an analyst alias and notes. Download the PDF summary or JSON evidence before leaving. Reviews are temporary and tied to a rule, entity and window start. Recalculating a window may select a different review. The browser resets reviews on dataset changes. Streamlit retains reviews for the current session. The PDF is an ASCII summary of up to eight related records. JSON contains the full context.

Risk starts at 15, 40 or 70 for low, medium or high. Add 5 per unit above threshold up to 20, then 10 for multiple source IPs, capped at 100. This heuristic prioritizes review. Overlapping rules are possible. No probability or confirmed incident is implied.

ATT&CK hypotheses use [password guessing](https://attack.mitre.org/techniques/T1110/001/) for account failures, [password spraying](https://attack.mitre.org/techniques/T1110/003/) for failures across accounts and [valid accounts](https://attack.mitre.org/techniques/T1078/) for success after failures. Logs alone cannot confirm credential reuse, intent or compromise. Other rules remain unmapped.

Read [privacy and handling](PRIVACY.md) and [security boundaries](SECURITY.md) before importing any file.

The analyzer returns the strongest qualifying window for each rule and entity, keeping the earliest tie. Unknown identifiers never form a shared group. Automatic investigation ranks findings, gathers nearby activity for the entity and its associated accounts or sessions, and recommends a verification step. Context extends one configured window on either side. Shared addresses, reused identifiers and normal network changes can create misleading links. An analyst makes the final decision.

## Verify or rebuild

```powershell
.\.venv\Scripts\python.exe -m unittest -v
.\.venv\Scripts\python.exe build_demo.py
```

Node.js enables the optional replay parity test. It compares the browser and Python findings at every replay step and with alternative settings. Publish only the generated index.html, replay.html, store.html, journal.html, pen.html and cart.html on gh-pages. Never publish local logs, archive files, databases or credentials.

## Test and deploy

Use Python 3.11, Node.js and Git. Install requirements in a virtual environment. Run `python release.py` to execute the tests and build the six public pages under `public-build/`. Open `public-build/index.html` for offline browser analysis, or use `python -m http.server 8787 --bind 127.0.0.1 --directory public-build` for the storefront exercise.

From a reviewed checkout with Git push access, `python release.py --publish` runs the same checks and pushes just the verified pages to the configured origin's gh-pages branch. GitHub Pages publishes from that branch. Changes to the synthetic samples require deliberate review of the fixture IDs in release.py. Never serve the source directory or include private archives in a build.
