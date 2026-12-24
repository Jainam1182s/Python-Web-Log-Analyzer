# Security policy

The static demo is for individual analysis of sanitized files. Keep Streamlit on loopback for personal use. It has shared databases and shop controls, without user isolation or role-based access. Never expose it as a public upload service.

The browser supports one UTF-8 text file up to 2 MiB, 10,000 lines, 8,192 characters per record and 2,000 valid events. Streamlit Quick upload accepts up to ten files totaling 2 MiB, 10,000 lines and 8,192 bytes per record. It checks combined limits after upload. Neither application accepts compressed archives for analysis. Work only on authorized inputs. Do not put secrets in notes.

Large files reads closed snapshots locally. Use only trusted directories for the inbox and saved SQLite scans. The service has no user isolation. Keep it on loopback, limit access to the data directory and budget disk and memory for temporary sorting and high-volume detection windows.

Reports are evidence summaries for human review. Validate hypotheses against independent records. Do not automatically block users based on these scores.

## Reporting a problem

Use GitHub private vulnerability reporting if enabled, otherwise contact the maintainer privately through their profile. Include the version, impact and safe synthetic reproduction steps. Never post real logs, credentials or personal data in issues.

## Release safeguards

Build from reviewed source on main. Run the Python and Node tests. Publish only the five HTML files produced by release.py. The release check rejects private archive files and checks the approved synthetic fixtures. Review dependency changes and protect repository write access.
