# Security policy

The static demo is for synthetic exercises only. Keep Streamlit on loopback for personal use. It has shared databases and shop controls, without user isolation or role-based access. Never expose it as a public upload service.

The public demo accepts no uploads or external feeds. The local Streamlit server limits each upload to 128 MiB and checks the ten-file, 128 MiB combined limit after upload. On a Windows loopback deployment, the native picker opens on the host. Only select authorized local files. Use the picker or data/inbox to avoid upload buffering. Neither application accepts compressed archives for analysis. Work only on authorized inputs. Do not put secrets in notes.

Log Analysis reads closed snapshots locally. Use only trusted directories for the inbox and saved SQLite scans. The service has no user isolation. Keep it on loopback, limit access to the data directory and budget disk and memory for temporary sorting and high-volume detection windows.

Reports are evidence summaries for human review. Validate hypotheses against independent records. Do not automatically block users based on these scores.

## Reporting a problem

Use GitHub private vulnerability reporting if enabled, otherwise contact the maintainer privately through their profile. Include the version, impact and safe synthetic reproduction steps. Never post real logs, credentials or personal data in issues.

## Release safeguards

Build from reviewed source on main. Run the Python and Node tests. Publish only the five HTML files produced by release.py. The release check rejects private archive files and checks the approved synthetic fixtures. Review dependency changes and protect repository write access.


## PostgreSQL

Use a dedicated database, restrict network access and keep credentials out of Git. Compose publishes only a loopback dashboard port. Review history is an application log, not a tamper-proof audit system. The deployment remains single-operator with no user authentication. See [deployment guidance](docs/OPERATIONS.md).
