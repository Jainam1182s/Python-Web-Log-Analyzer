# Detection quality and scan performance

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

One local run per size on Windows x64, Python 3.11.9 and SQLite 3.45.1. Each size runs in a fresh process with the default 5,000-event batch size and five-minute window.

| Valid input events | Scan time | Events/s | Peak process memory | Final SQLite file |
|---:|---:|---:|---:|---:|
| 10,000 | 0.474 s | 21,076 | 96.1 MiB | 1.8 MiB |
| 100,000 | 3.904 s | 25,616 | 123.3 MiB | 18.0 MiB |
| 1,000,000 | 41.381 s | 24,166 | 161.9 MiB | 180.2 MiB |

Run all three sizes with `python benchmark.py` or use `python benchmark.py --size 10000` for a quick check. The command generates temporary JSON Lines files and uses an isolated SQLite directory even if PostgreSQL is configured. It verifies the valid count, two rejected lines, one excluded duplicate and two findings before printing results. Temporary input and databases are removed after each run.

Timing includes ingestion, indexing, detection and finalizing the database. It excludes input generation and dashboard rendering. Peak memory is the process high-water mark including imports and generation. Temporary disk use can exceed the final file size.

The sample mostly contains successful web requests with 200 rotating source addresses and a short authentication sequence across a batch boundary. More distinct identifiers, more findings, other disks and competing processes can change the result. This measures one offline workload. It does not establish maximum live throughput or PostgreSQL performance.
