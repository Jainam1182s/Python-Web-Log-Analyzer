# Web log access management

## Operations Console

Start the private console as described in [TEAM.md](TEAM.md). Sign in with the initial administrator key. Expand **People and web log collectors**. Use a unique alias with no personal details. Select a role, then create access. Deliver any one-time display of a key privately. Do not paste it in issues, screenshots or public pages.

| Role | Allowed operations |
|---|---|
| Viewer | Summary and restricted queue. A managed viewer key also works directly on the mobile summary endpoint. |
| Executive | Aggregate summary and scheduled counts only. No alert queue, notes or evidence. |
| Auditor | Restricted queue and recent operations audit history without raw evidence or edits. |
| Analyst | Viewer capabilities plus verified evidence, review and report export |
| Admin | Analyst capabilities plus policy, backups, collector and user management |
| Web log collector (agent) | Submit normalized events to POST /ingest only. No console sign-in or evidence access. |

One deployment, journal and identity registry per organization. Separate volumes, evidence keys, identity clients and operator keys are essential. Roles apply across that organization. There is no per-department or per-source partition within a deployment. The personal Streamlit dashboard is single-operator, not an alternative team interface.

Managed keys expire in 90 days. Rotating a key enables access again and invalidates old keys and console sessions. Disable an identity to remove its access. Role changes also terminate its active sessions. Revoke a session to terminate just that session. Access checks apply on subsequent requests. Browser sessions expire after 15 minutes without API activity or eight hours total, whichever comes first. Background notification polls do not renew the session. Logout clears the console session. It does not close an external identity provider session or delete files already downloaded.

Team Compose requires human WLA_USERS keys to obtain a session through POST /identity/login. Standalone deployments retain direct API compatibility unless WLA_SESSION_ONLY=1 is set. Collector intake and managed mobile viewer access remain separate. They are managed by the deployment owner. Remove or rotate them in the server environment and restart all instances. They are not managed through the directory. Keep a separate offline recovery procedure for administrative access.

The access.db registry is separate from journal.db. Event recovery does not roll permissions back. Secure the registry as private operational state. It contains credential digests, aliases, session metadata, optional provider subject bindings and up to 10,000 access records. Protect any independent registry backup. Expired sessions are purged during login and directory access.

## Browser and API security

The Operations Console uses an HttpOnly, Secure, SameSite=Strict host cookie. The browser sends a same-origin console header. State changes also require the configured origin. Use a dedicated HTTPS hostname for the console. Team Compose derives WLA_PUBLIC_ORIGIN from SITE_HOST. For another trusted TLS proxy set WLA_PUBLIC_ORIGIN to the exact public HTTPS origin without a trailing slash. Keep the upstream port private. The loopback Chrome workflow uses the same secure cookie. If the browser rejects it, use HTTPS.

The sign-in key is cleared on submission. The console never stores a session bearer token in JavaScript. Admins still see a new credential once for private handoff. Prefer organizational sign-in to avoid issuing personal keys. Non-browser API clients can still request bearer sessions without browser headers. Keep bearer credentials and server environment secrets out of frontend bundles and logs.

Managed personal keys use Argon2id with a random salt, 64 MiB of memory, three iterations and one lane. A public lookup prefix selects the verifier. Older personal keys migrate after successful console login. Rotate mobile-only keys to migrate them. Random collector keys, session handles and bootstrap API keys use digest lookup. The application does not maintain user-chosen passwords. Organization passwords remain with the identity provider.

Login allows 20 attempts per peer per minute. The private API defaults to 600 requests per identity per minute per process. Rejected calls and mobile authentication attempts have separate peer budgets. Shared proxies can group users. Enforce limits at the trusted edge for distributed deployments. Sign-out remains available if the identity budget runs out.

## Optional organization sign-in

Use a dedicated Keycloak realm and public authorization-code client. Enable PKCE S256, require HTTPS, disable direct password grants and use an exact redirect origin with a trailing slash. Register and verify users in the provider. Enforce a real MFA or passkey authentication flow and configure the matching assurance level in its ID token. Configure password recovery, email verification and recovery codes in the provider. Do not issue personal key alternatives to staff who must use SSO.

Set WLA_ISSUER to the realm URL such as https://identity.example/realms/team, WLA_CLIENT to the public client ID, WLA_REDIRECT to the exact HTTPS console root, and WLA_MFA_ACR to the required assurance value. Set ID token lifetime to at most 900 seconds. Avoid logging callback query strings. The console exchanges an authorization code, checks the token signature against the realm keys and verifies issuer, audience, nonce, expiration and assurance level. Then it checks the pre-approved subject. Assign that immutable subject to a new account in the administrator form. Subject accounts have no local password. For recovery use your identity provider. The service does not create a hosted realm or self-register unknown identities.

Verify login, denied users, MFA, account removal, recovery and sign-out in a staging realm before production. The local login throttle applies per client host per process. A shared proxy address can group clients. Apply trusted proxy rate limiting at the edge for hosted deployments.

## Choose the right source

| Goal | Setup |
|---|---|
| Analyze an existing access log | Open **Operational → Log Analysis** and select an authorized file. |
| Watch new web requests privately | Run **python private_agent.py setup** and then **python private_agent.py run**. Select the private agent in Live monitoring. Sharing is optional. |
| Monitor a verified site | Use **Data sources** and the website wizard. A URL can show availability. Request analysis requires an authorized log feed and the site's own receiver key. |
| Send events directly to the team console | Create a separate **Web log collector** for each sender. Use its bearer key with the [team API](TEAM.md). Replace the key before expiry and disable unused senders. |

Keep these credentials separate. The website receiver and private summary portal use their own authentication. Existing team collector keys remain valid until rotated, disabled or expired. The console shows source inactivity based on received events. Check traffic and collector connectivity before concluding why a source is quiet.

Continuous collection needs a running host and process. The website forwarder checks file identity and size at each batch. It retries a missing file for up to 30 seconds during rotation after the first checkpoint. A prolonged gap requires a restart. Unread lines left in the renamed file and fast truncate-and-refill cycles may need manual reconciliation.
