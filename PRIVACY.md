# Privacy and handling

Use only records you are allowed to process. Remove secrets and confidential data before opening them. Use synthetic samples for interviews and shared screens.

## Public browser lab

Log Analysis reads one file in the current browser tab. The application does not send its contents to a server. Hosting providers receive ordinary page requests, and Live monitoring makes a request for the chosen training page. External links open third-party sites. The theme choice uses browser local storage. Events and reviews use memory. Clear the file or close the tab when finished. Downloads remain on the device.

## Local deployment

For browser-only analysis, build the demo and open index.html locally. The storefront request exercise needs an HTTP server. Streamlit uploads go to the machine running Python. Streamlit buffers uploads. Small files are analyzed in memory. Larger uploads are combined in a temporary file during the scan. A crash may leave temporary files on disk. SQLite stores collected shop and collector events across restarts until the operator removes them. Stop collection before archiving or deleting database files. Protect backups and apply your own retention schedule. Do not share this single-user service with other users.

Each disk scan stores normalized values, optional event IDs, fingerprints, source line numbers, rejection reasons, settings and findings locally under `data/runs/`. Masking affects presentation and exports. Original identifiers remain in the database. Protect `data/inbox/`, databases, temporary storage and exported files. Scan rotation and live collector retention are opt-in cleanup policies. They do not erase original inputs or existing backups.

## Masking and downloads

In-memory Log Analysis defaults to per-batch aliases for IP, account, session and path. Query strings and fragments are dropped. Aliases preserve grouping within a batch. Times, statuses and patterns may still identify people. Masking leaves the original file and SQLite unchanged. Live aliases can change as older rows roll off. Analyst aliases and notes are never automatically redacted. Inspect reports before sharing. Clear prior downloads separately. This project provides no guarantee of anonymization.
