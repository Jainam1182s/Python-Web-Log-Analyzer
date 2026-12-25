# Privacy and handling

Use only records you are allowed to process. Remove secrets and confidential data before opening them. Use synthetic samples for interviews and shared screens.

## Public browser lab

Only built-in synthetic events are available. The hosting provider receives ordinary page requests. The browser stores the theme locally. Review notes and downloaded reports can contain what you type, so use fictitious aliases and notes.

## Local deployment

The website monitor sends periodic requests to the verified host. The agent forwards normalized data, including identifiers and paths, to the chosen receiver. Disconnecting stops checks and invalidates the key. It does not erase saved records. Streamlit uploads go to the machine running Python. The loopback Windows file picker reads selected files directly on the host. Large direct scans save normalized data without an upload or joined input copy. Streamlit buffers browser uploads. Small files are analyzed in memory. Larger uploads are combined in a temporary file during the scan. A crash may leave temporary files on disk. SQLite stores collected shop and collector events across restarts until the operator removes them. Stop collection before archiving or deleting database files. Protect backups and apply your own retention schedule. Do not share this single-user service with other users.

Each disk scan stores normalized values, optional event IDs, fingerprints, source line numbers, rejection reasons, settings and findings locally under `data/runs/`. Masking affects presentation and exports. Original identifiers remain in the database. Protect `data/inbox/`, databases, temporary storage and exported files. Scan rotation and live collector retention are opt-in cleanup policies. They do not erase original inputs or existing backups.

## Masking and downloads

In-memory Log Analysis defaults to per-batch aliases for IP, account, session and path. Query strings and fragments are dropped. Aliases preserve grouping within a batch. Times, statuses and patterns may still identify people. Masking leaves the original file and SQLite unchanged. Live aliases can change as older rows roll off. Analyst aliases and notes are never automatically redacted. Inspect reports before sharing. Clear prior downloads separately. This project provides no guarantee of anonymization.


## Database deployment

When configured, PostgreSQL stores normalized live records, scan schemas and saved review revisions. The standalone review log is data/reviews.sqlite3. The training shop stays local. Masking also aliases device, resource, asset, country and coordinates in new investigation views. The underlying records remain identifiable. Use synthetic or appropriately authorized inputs. Review notes can contain personal information. Restrict database and backup access and set retention before enabling storage.
