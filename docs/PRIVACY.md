# Trust Center

Start with **Live monitoring → Private agent** on the desktop. No account, website proof or network connection is needed for reading an authorized local file. Use only logs you have permission to monitor. The public [simulation](https://jainam1182s.github.io/Python-Web-Log-Analyzer/#live) uses generated events. Start the simulated feed, then open **Trust Center** to try consent and deletion in memory.

## Start on Windows

Use the project terminal with the virtual environment active. Run these once to open the file picker and start watching new lines.

```powershell
python private_agent.py setup
python private_agent.py run
```

In another terminal run `python dashboard.py` to investigate or export reports. The agent continues without a browser. Press Ctrl+C to stop the foreground worker. On Windows you can instead run `.\PrivateAgent.ps1 Start` after setup to register a limited task for the current user and start it at sign-in. Use Status, Stop or Remove in place of Start. Remove unregisters it. Stop alone leaves sign-in enabled. Task registration depends on local policy. Use the foreground command if unavailable. On Linux the setup prompt accepts an absolute path and a service manager can supervise the same run command. Use a dedicated unprivileged account with read-only source permissions. The program does not change system permissions.

| Choice | What happens |
|---|---|
| Private agent, default | Local rule evaluation. No network delivery. |
| Private agent, paired | One latest summary per minute over HTTPS. Credentials permit submission only. |
| Website and website forwarder agent.py | Private deployment only. Sends normalized events to a trusted receiver. A website proof confirms domain control. The existing key also permits status and findings. |
| Desktop imports, saved investigations, collector and exports | Separate data stores. Protect access, disk encryption, retention and backups yourself. |

## Check the outgoing summary

For the synthetic **Identity to export** exercise the counts are three High, zero Medium and zero Low. Optional categories are 21, 38 and 40. The receiver sees counts of findings in the current window. Repeated snapshots can describe the same findings.

The website receiver, the private summary portal and the [Operations Console](TEAM.md) have separate credentials. The console agent submits event records. A paired private agent submits only the selected summary. Never reuse a token between services.

## Control sharing

1. Run `python private_agent.py preview` to inspect both previews. Counts are current findings across the local window, so do not add consecutive snapshots together.
2. Optional team sharing needs the service below. An owner signs in, chooses retention, confirms consent and creates a credential. Copy it once. Never put it in a URL, a screenshot or Git.
3. Run `python private_agent.py pair`. Check the portal hostname independently. Select whether to include rule numbers and review the summary before typing SHARE. Paste the credential at the hidden prompt. Repeat after rotation. The worker picks up changes within a minute.
4. Run `python private_agent.py unpair` to stop future sends. A request already in progress may complete. Use **Revoke and delete** in the portal to invalidate the credential and delete that agent’s snapshots. Stop the worker and run `python private_agent.py erase` to remove the local agent files, including its device key. The original log, exported reports, backups and independent dashboard data remain.

An example of the complete body with rule numbers disabled is `{"high":3,"medium":0,"low":0,"categories":[]}`. Network operators can see metadata such as time and source address. The portal sees random organization and agent IDs. Even counts may reveal operational activity. The agent rejects redirects and has no listener or remote control protocol. Restrict outbound access to the approved endpoint.

The private agent keeps a rolling window of up to 10,000 events in complete batches, with a 24-hour arrival cutoff. It uses the 40 default checks. Very fast rotation, long outages or bursts beyond the window can lose coverage. Offline snapshots are replaced by the latest scan. Use the saved scan workflow for complete historical review. Expired events are excluded on read and pruned while running. Stopping the worker suspends physical cleanup. Local files under ~/.web-log-analyzer use authenticated encryption for the source path, event window, pairing and summaries. The cursor contains file identity, hash and offset. Windows protects the device key with user DPAPI. Unix relies on private directory permissions for the key. Use full-disk encryption and protect the running account. This does not defend against compromise of the endpoint.

## Optional team portal for administrators

This is a separate service for controlled testing. The public demo and the desktop Compose setup do not start it. Never put the desktop dashboard, its data directory or port 8765 behind the team hostname.

1. Use an isolated PostgreSQL 16 database. Run `psql -v ON_ERROR_STOP=1 -f database/portal.sql` as a migration administrator once. Create a separate restricted login with `CREATE ROLE portal_app LOGIN IN ROLE soc_portal;` and set its password privately with `\password portal_app`. Use a separate database per environment. Do not grant table ownership, role administration, schema creation, superuser or RLS bypass. Use verified TLS to remote PostgreSQL. RLS scopes each transaction to the signed organization claim. The service itself is trusted to set that claim. A compromised application process can abuse its database privileges.
2. Register a public browser client with a trusted OpenID Connect provider. Require authorization code with S256 PKCE, an exact HTTPS root callback ending in /, token endpoint CORS for this origin only, and MFA with a passkey option. Configure a dedicated assurance value issued only after the required authentication. No password or passkey material goes to the portal. Disable implicit grants. The provider must issue RS256 JWT access tokens with at most 15 minutes of lifetime, sub, iss, aud, exp, iat, azp matching the client, scope including soc.api, acr matching the required MFA assurance, org_id as a UUID and soc_role as owner, analyst or viewer. Map these from administrator-controlled assignments only. An ID token must never have this API audience. Test real passkey enrollment, recovery, MFA and account suspension with your provider before any rollout.
3. Inject the following settings into the service from a secret manager. Keep secrets outside the repository and the database. No default accounts or test login exist.

| Variable | Value |
|---|---|
| PORTAL_ORIGIN | Exact HTTPS origin, no path |
| PORTAL_ISSUER, PORTAL_JWKS | Trusted issuer and signing key endpoint |
| PORTAL_AUTHORIZE, PORTAL_TOKEN | Provider authorization and token URLs |
| PORTAL_CLIENT, PORTAL_AUDIENCE, PORTAL_MFA_ACR | Registered client, distinct API audience and required assurance value |
| PORTAL_DB | Restricted PostgreSQL connection string |
| PORTAL_KEY | Persistent, separately backed up, URL-safe base64 of 32 random bytes. Generate once with Python secrets.token_urlsafe(32) and append one = padding character. |

4. In a dedicated environment with requirements.txt installed run `python -m uvicorn portal:api --host 127.0.0.1 --port 8787 --proxy-headers --forwarded-allow-ips 127.0.0.1 --no-access-log`. Place a trusted TLS proxy on that same host. Preserve Host, overwrite forwarded headers, set the forwarded scheme to https, and exclude credentials, request bodies and query strings from logs. Apply ingress size, timeout and distributed rate limits. The service also applies per-process limits per minute of 180 requests per client address, 60 per operator and 6 per agent token. No automatic cross-region or global quota is provided.
5. Open the HTTPS origin. Analysts can read summaries. Owners can also inspect recent access, create agents, rotate credentials and revoke with deletion. Closing the portal session clears the in-memory token. Sign out at the provider separately. Account changes may take until access token expiry. Agent credentials expire in 30 days. Rotate before expiry. Only digests are stored on the server. Rotation invalidates the previous token. Keep secrets out of support requests.

Snapshots are encrypted with AES-GCM and bound to their organization and device. They expire after 1, 7 or 30 days or earlier upon agent expiry or revocation. The team view shows the latest per device. A restricted cleanup function removes expired rows on startup and hourly. Pseudonymous access and consent audit records expire after 30 days. Request rejection status goes to service logs. Operators must set separate backup and infrastructure log policies. Protect the encryption key separately. Changing it without re-encrypting retained snapshots makes them unreadable.

## Verification and deployment limits

Run `python release.py` for local checks. To run the isolated organization test, provision a fresh disposable database with database/portal.sql and a restricted test login. Set PORTAL_DB and PORTAL_INTEGRATION=1 in the test process and run `python -m unittest tests.test_privacy`. The tests use generated signing keys and simulated provider claims. Never point integration tests at production.

Before inviting customers, independently review the code and hosting, verify the actual identity provider and proxy, practice recovery and key rotation, test load, arrange incident response, and publish the actual operator’s privacy and retention terms. This implementation is not an independent audit or certification.

Design references include [OAuth security best practices](https://www.rfc-editor.org/rfc/rfc9700.html), [PostgreSQL row security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) and [PyJWT validation](https://pyjwt.readthedocs.io/en/stable/api.html).

## Existing dashboard and demo privacy

Use only records you are allowed to process. Remove secrets and confidential data before opening them. Use synthetic samples for interviews and shared screens.

## Public browser lab

Only built-in synthetic events are available. The hosting provider receives ordinary page requests. The browser stores the theme locally. Review notes and downloaded reports can contain what you type, so use fictitious aliases and notes.

## Local deployment

The website monitor sends periodic requests to the verified host. The website forwarder agent.py forwards normalized data, including identifiers and paths, to the chosen receiver. Disconnecting stops checks and invalidates the key. It does not erase saved records. Streamlit uploads go to the machine running Python. The loopback Windows file picker reads selected files directly on the host. Large direct scans save normalized data without an upload or joined input copy. Streamlit buffers browser uploads. Small files are analyzed in memory. Larger uploads are combined in a temporary file during the scan. A crash may leave temporary files on disk. SQLite stores collected shop and collector events across restarts until the operator removes them. Stop collection before archiving or deleting database files. Protect backups and apply your own retention schedule. Do not share this single-user service with other users.

In SQLite mode each disk scan stores normalized values, optional event IDs, fingerprints, source line numbers, rejection reasons, settings and findings locally under `data/runs/`. Masking affects presentation and exports. Original identifiers remain in the database. Protect `data/inbox/`, databases, temporary storage and exported files. Scan rotation and live collector retention are opt-in cleanup policies. They do not erase original inputs or existing backups.

## Masking and downloads

In-memory Log Analysis defaults to per-batch aliases for IP, account, session and path. Query strings and fragments are dropped. Aliases preserve grouping within a batch. Times, statuses and patterns may still identify people. Masking leaves the original file and SQLite unchanged. Live aliases can change as older rows roll off. Analyst aliases and notes are never automatically redacted. Inspect reports before sharing. Clear prior downloads separately. This project provides no guarantee of anonymization.


## Database deployment

When configured, PostgreSQL stores normalized live records, scan schemas and saved review revisions. The standalone review log is data/reviews.sqlite3. The training shop stays local. Masking also aliases device, resource, asset, country and coordinates in new investigation views. The underlying records remain identifiable. Use synthetic or appropriately authorized inputs. Review notes can contain personal information. Restrict database and backup access and set retention before enabling storage.

## Team permissions

| Signed role | Tenant totals | Agent summaries and shared rule IDs | Audit history and credential management |
|---|---|---|---|
| viewer | Yes | No | No |
| analyst | Yes | Yes | No |
| owner (administrator) | Yes | Yes | Yes |

The API calculates viewer totals on the server from the latest unexpired summary per reporting agent. It omits links, agent identifiers, timestamps and rule IDs. The counts can overlap when multiple agents observe the same traffic. These roles apply to the optional team portal only. Keep the local Streamlit workspace private to its operator.
