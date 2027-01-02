# Detection quality and scan performance

## Verification scope

Run commands from the repository root with the Python 3.11 project environment active, Git available and Node installed.

| Command | What to check |
| --- | --- |
| `python -m pip check` | Installed dependencies agree |
| `python -m unittest discover -v` | Default suite including Streamlit, API and browser-rule checks |
| `python release.py` | Repeat discovery, verify fixture IDs and build the public website and synthetic demo |
| `python -m tests.test_accuracy` | Recompute the labeled results below |

Two integration tests require disposable PostgreSQL databases. Run [dashboard storage](OPERATIONS.md#validation) and [portal isolation](PRIVACY.md#verification-and-deployment-limits) separately. The latter uses generated identity claims. Neither exercises a production identity provider. Never point the tests at live data.

Use the test count printed by discovery for the current checkout. This pilot passed 100 default tests plus both opt-in tests on disposable PostgreSQL databases. The default discovery command lists the two opt-in tests as skipped when those databases are absent.

GitHub Actions runs the release check with Python warnings treated as errors. The verification job runs the portal test on disposable PostgreSQL. The security job checks dashboard storage and persistence with the scanned Compose images. The proxy job checks HTTPS, redirects and protected routes.

Trivy 0.77.0 can warn about missing lifecycle metadata for Alpine 3.25. Its [built-in table](https://github.com/aquasecurity/trivy/blob/v0.77.0/pkg/detector/ospkg/alpine/alpine.go) ends at 3.24. [Alpine lists support](https://alpinelinux.org/releases/) through 1 November 2028 for 3.25. Check package findings separately from this lifecycle warning when reviewing CI.

## Operations Console event identity

Run `python -m unittest tests.test_operations` to check the worker and policy preview. Five distinct same-time agent denials and three same-time cloud login failures trigger their respective rules. Replaying those IDs adds zero events. A separate test checks that identical website and collector rows without IDs still collapse. These integration tests are separate from the 87 labeled cases below.

The backup tests cover admin permissions, newer live edits, restored reviews, repeat recovery, file changes, wrong keys, failed evidence checks, busy operations and limited disk space. The Operations Console tests also check sequence boundaries, out-of-order delivery, late evidence across buckets, disabled policies, overdue deadlines, source silence, stale review conflicts, role restrictions, evidence tampering and review retention. The Critical correlation is a separate worker check outside the benchmark below.

## Source comparison

The same seven synthetic **Identity to export** events produced three High findings with both paths. Local detection retained the critical billing label and ranked each at 85. Website ingestion assigned the verified host and standard criticality, ranking each at 70. This difference comes from the asset bonus. A risk score is a review priority.

## Detection checks

Run `python -m tests.test_accuracy` from the repository root with the virtual environment active. Each of 87 synthetic cases asks whether **one named rule** should fire. Forty positive and forty negative cases exercise the core and behavior rules. Seven more cases cover duplicate imports, ambiguous timestamps, expired credentials and repeated requests to one URL.

| Default filters | True positives | False positives | True negatives | Missed | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Off | 42 | 5 | 40 | 0 | 89.36% | 100% | 94.38% |
| On | 40 | 1 | 44 | 2 | 97.56% | 95.24% | 96.39% |

The defaults suppress three duplicate-import alerts and one repeated broken link. Two useful signals can also disappear. Identical records may represent distinct attempts when timestamps have low resolution. A single targeted missing URL can be important even when no second path appears. An authorized client with expired credentials still triggers a denial alert. Check event identifiers, source health and account ownership before escalating.

These are regression fixtures with intentionally selected examples. They cannot predict production precision, recall or false alerts per day. A case can trigger additional checks. The score considers its target rule only.

Run `python -m unittest tests.test_accuracy tests.test_behavior` to compare complete sets of triggered rule names between the in-memory and SQLite paths with default filters, test behavior evidence, and check the 16 browser rules against their Python equivalents. Node.js is required for browser parity. The public lab has a separate guided identity example.

## SQLite benchmark

One maintenance run per size on Windows x64, Python 3.11.9 and SQLite 3.45.1. Other tests ran concurrently during part of this measurement. Each size runs in a fresh process with the default 5,000-event batch size and five-minute window.

| Valid input events | Scan time | Events/s | Peak process memory | Final SQLite file |
|---:|---:|---:|---:|---:|
| 10,000 | 0.681 s | 14,694 | 97.2 MiB | 1.8 MiB |
| 100,000 | 4.770 s | 20,964 | 124.3 MiB | 18.0 MiB |
| 1,000,000 | 47.356 s | 21,116 | 162.9 MiB | 180.2 MiB |

Run all three sizes with `python benchmark.py` or use `python benchmark.py --size 10000` for a quick check. The command generates temporary JSON Lines files and uses an isolated SQLite directory even if PostgreSQL is configured. It verifies the valid count, two rejected lines, one excluded duplicate and two findings before printing results. Temporary input and databases are removed after each run.

Timing includes ingestion, indexing, detection and finalizing the database. It excludes input generation and dashboard rendering. Peak memory is the process high-water mark including imports and generation. Temporary disk use can exceed the final file size.

The sample mostly contains successful web requests with 200 rotating source addresses and a short authentication sequence across a batch boundary. More distinct identifiers, more findings, other disks and competing processes can change the result. This measures one offline workload. It does not establish maximum live throughput or PostgreSQL performance.

## Pilot measurements

A Windows run on synthetic data processed 1,000,000 valid events in 35.288 seconds at 28,338 events per second. Peak process memory reached 163.3 MiB. The analysis database used 180.2 MiB. This is one local file run. It does not measure API throughput.

Four concurrent senders delivered 1,200 events and retried each once in a 60.56-second intake rehearsal. The final journal contained exactly 1,200 events, the worker reached the last stored ID and no context overflow was reported. This test bypasses HTTP, uses controlled bursts and checks signatures at the end. SQLite can skip IDs on duplicate inserts.

Six separate HTTP cases cover positive and negative boundaries for method changes, response errors and rate limits. All six passed. Keep these distinct from the 87-case accuracy benchmark. The HTTP example groups identical rate-limit evidence within one evaluation. Different evidence sets, earlier incidents and different windows can still generate separate cases.
