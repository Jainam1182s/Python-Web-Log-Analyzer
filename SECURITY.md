# Security policy

The static demo is for synthetic exercises only. Keep Streamlit on loopback for personal use. It has shared databases and shop controls, without user isolation or role-based access. Never expose it as a public upload service.

The public demo accepts no uploads or external feeds. The local Streamlit server limits each upload to 128 MiB and checks the ten-file, 128 MiB combined limit after upload. On a Windows loopback deployment, the native picker opens on the host. Only select authorized local files. Use the picker or data/inbox to avoid upload buffering. Neither application accepts compressed archives for analysis. Work only on authorized inputs. Do not put secrets in notes.

Log Analysis reads closed snapshots locally. Use only trusted directories for the inbox and saved SQLite scans. The service has no user isolation. Keep it on loopback, limit access to the data directory and budget disk and memory for temporary sorting and high-volume detection windows.

Reports are evidence summaries for human review. Validate hypotheses against independent records. Do not automatically block users based on these scores.

## Reporting a problem

Use GitHub private vulnerability reporting if enabled, otherwise contact the maintainer privately through their profile. Include the commit ID, impact and safe synthetic reproduction steps. Never post real logs, credentials or personal data in issues.

## Credentials and access boundaries

- The website proof file is public. Protect the separate site key, which authorizes event ingestion, status and findings for that site. Disconnecting preserves stored batches.
- The private detector can run unpaired. Its optional portal credential submits summaries. Unpair locally and revoke the link in the portal when retiring a device. Review [privacy and retention](docs/PRIVACY.md).
- The [Operations Console](docs/TEAM.md) has separate bearer roles. Protect the evidence key independently of the journal. Treat notes, aliases, PDF, CSV and JSON exports as sensitive.
- Keep the desktop private even when the optional administrator gate is enabled. Its local controls and saved data are shared within that deployment.

## Release safeguards

Build from reviewed source on main. Run the Python and Node tests. Publish only the five HTML files produced by release.py. The release check rejects private archive files and checks the approved synthetic fixtures. Review dependency changes and protect repository write access.


## PostgreSQL

Use a dedicated database, restrict network access and keep credentials out of Git. Desktop Compose publishes a loopback dashboard port. Team Compose publishes ports 80 and 443 through Caddy. Restrict access before starting it. See [pilot safeguards](docs/READINESS.md). Review history is an application log, not a tamper-proof audit system. The desktop is single-operator. Authentication is off by default. A configured WLA_USERS setting requires an administrator key on the desktop. See [deployment guidance](docs/OPERATIONS.md).

## Web log collector access

Keep access.db and its sidecars private. Issue each team sender an individual intake key. Keep keys out of logs, URLs and screenshots. Disable retired senders and revoke compromised user sessions. See [access and retention](docs/ACCESS.md). The public demo uses synthetic events only.
