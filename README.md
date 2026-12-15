# Web Log Analyzer | HTTP security triage

**[Explore the incident in your browser](https://jainam1182s.github.io/Python-Web-Log-Analyzer/)** · [Sample log](sample.log) · [Detection logic](analyzer.py) · [Tests](test_triage.py)

Which source would you investigate first? This Python and Streamlit dashboard groups HTTP errors by source IP and time, then shows the surrounding requests so an analyst can check what happened next.

The browser demo is an expandable report generated from 20 synthetic requests across three IPs. The full Streamlit app opens with the same case and supports uploads, filtering, traffic charts and JSON export.

## Investigation notes

| Source | Evidence in UTC | Next check |
| --- | --- | --- |
| 192.0.2.42 | Five 401 responses on `POST /login` between 09:00 and 09:02, followed by a 200 at 09:02:30 | Prioritize this sequence. Check application login outcomes and session creation. A login form can return 200 even after a failed attempt. |
| 198.51.100.8 | Eight 404 responses on different archive paths in under three minutes | Compare the paths with recent content changes and crawler activity before escalating. |

## Run the dashboard

Use Python 3.11 in a virtual environment.

```sh
git clone https://github.com/Jainam1182s/Python-Web-Log-Analyzer.git
cd Python-Web-Log-Analyzer
python -m pip install -r requirements.txt
python -m streamlit run app.py
```

Select **192.0.2.42** under **Investigate a source**. Leave the status filter empty to see all six requests. Switch to **Traffic profile** for request counts by active minute, status, path and IP.

## How the rules work

- The [parser](parser.py) accepts Common and Combined logs with an IP address and a three-part HTTP request. It normalizes timestamps to UTC, drops query strings, treats missing byte counts as zero and reports skipped lines.
- For each IP, the analyzer counts responses in a rolling five-minute window including both endpoints. Five 401/403 responses or eight 404 responses trigger a finding. Repeated paths count. The dashboard shows the busiest qualifying window per rule and IP.
- These thresholds are examples. Shared IPs can combine unrelated users, and low-volume activity may fall below both thresholds. Tune them against normal traffic before operational use.

Use sanitized logs. The app reads uploads in memory. IPs and paths remain visible, and exported findings include IP addresses.

## Reproduce the results

```sh
python -m unittest -v
python build_demo.py
```

The tests cover invalid input, Combined logs, timezone conversion, the five-minute boundary and dashboard filtering. The report generator writes `index.html` from `sample.log`. GitHub Pages serves the copy on the `gh-pages` branch.
