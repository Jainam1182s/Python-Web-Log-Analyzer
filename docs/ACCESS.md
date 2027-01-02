# Access and device monitoring

## Personal Windows monitoring

This opt-in monitor is independent of the team console and synthetic demo. From a source checkout with the project environment active, use:

```powershell
python tools/windows_monitor.py enable
python tools/windows_monitor.py check
```

New Windows evaluation packages also include **Enable local monitoring.cmd** and **Disable local monitoring.cmd**. Enable only one copy. Disable startup before moving or uninstalling the application.

This installs a per-user Startup shortcut and copies the local collector into the user's AppData/Local/WebLogAnalyzer/Endpoint directory. It uses the active Python environment's pythonw.exe. Keep that environment installed. Repeat enable after updating the source code. It requires no administrator rights. Windows can restrict startup applications or blocked PowerShell commands.

Sign in to Windows to start monitoring. Use the notification area icon to see source status, pause, resume or stop until next login. To start manually in a terminal, run **python ops_endpoint.py tray**. Do not run duplicate instances. To disable future starts, run **python tools/windows_monitor.py remove** and stop the running tray monitor. Removal preserves data. Delete the private Endpoint directory only after stopping and only if you intend to discard the history.

Open **Operational → Dashboard → This device** on loopback for status and recent activity. Refresh the panel to see changes. You can also run **python ops_endpoint.py status** locally. Never post that output publicly. The first successful read starts at the newest record. Pause intentionally discards collection coverage and resets the baseline. The monitor polls approximately every 15 seconds while signed in, including when the dashboard is closed. It cannot collect during shutdown. Retained events can be picked up on restart unless logs roll over. A reset cursor can indicate a gap. Do not infer safety from silence.

The collector asks the Windows event reader for allowed IDs and projects record number, channel, event ID and time only. Counts, labels and severity are derived locally. It does not request formatted event messages, passwords, user names, command lines or network addresses. No network sender, hosted account or log forwarding is enabled by the installer. Access depends on existing user permissions and audit policy. Disabled and unreadable sources are shown separately where Windows permits discovery.

| Source | Selected IDs |
|---|---|
| System | 6008, 7045 |
| Application | 1000, 1001 |
| Security | 4624, 4625, 1102, 4720, 4732 |
| Defender Operational | 1116, 1117, 5001 |
| Task Scheduler Operational | 106, 140 |

Five failed logons across the device in five minutes trigger review. Audit clearing, Defender detection and disabled real-time protection get high priority. These are event-ID heuristics. Confirm the provider and surrounding context in Event Viewer. The personal collector does not feed the separate team journal. Local SQLite is unencrypted. Protect the user profile and disk. Automatic pruning at successful polls keeps at most seven days and 50,000 metadata records. The panel displays the latest 100. Old data may remain while monitoring is stopped.

## Operations Console

Start the private console as described in [TEAM.md](TEAM.md). Sign in with the initial administrator key. Expand **People, sessions and devices**. Use a unique alias with no personal details. Select a role, then create access. Deliver any one-time display of a key privately. Do not paste it in issues, screenshots or public pages.

| Role | Allowed operations |
|---|---|
| Viewer | Summary and restricted queue. A managed viewer key also works directly on the mobile summary endpoint. |
| Executive | Aggregate summary and scheduled counts only. No alert queue, notes or evidence. |
| Auditor | Restricted queue and recent operations audit history without raw evidence or edits. |
| Analyst | Viewer capabilities plus verified evidence, review and report export |
| Admin | Analyst capabilities plus policy, backups, device and user management |
| Agent | Event intake and coarse device status only. No user sign-in. |

One deployment, journal and identity registry per organization. Separate volumes, evidence keys, identity clients and operator keys are essential. Roles apply across that organization. There is no per-department or per-source partition within a deployment. The personal Streamlit dashboard is single-operator, not an alternative team interface.

Managed keys expire in 90 days. Rotating a key enables access again and invalidates old keys and console sessions. Disable an identity to remove its access. Role changes also terminate its active sessions. Revoke a session to terminate just that session. Access checks apply on subsequent requests. Browser sessions expire after 15 minutes without API activity or eight hours total, whichever comes first. Polling counts as API activity. Logout clears the console session. It does not close an external identity provider session or delete files already downloaded.

Existing WLA_USERS credentials remain direct API credentials for compatibility. They are managed by the deployment owner. Remove or rotate them in the server environment and restart all instances. They are not managed through the directory. Keep a separate offline recovery procedure for administrative access.

The access.db registry is separate from journal.db. Event recovery does not roll permissions back. Secure the registry as private operational state. It contains credential digests, aliases, session metadata, optional provider subject bindings and up to 10,000 access records. Protect any independent registry backup. Expired sessions are purged during login and directory access.

## Optional organization sign-in

Use a dedicated Keycloak realm and public authorization-code client. Enable PKCE S256, require HTTPS, disable direct password grants and use an exact redirect origin with a trailing slash. Register and verify users in the provider. Enforce a real MFA or passkey authentication flow and configure the matching assurance level in its ID token. Configure password recovery, email verification and recovery codes in the provider. Do not issue personal key alternatives to staff who must use SSO.

Set WLA_ISSUER to the realm URL such as https://identity.example/realms/team, WLA_CLIENT to the public client ID, WLA_REDIRECT to the exact HTTPS console root, and WLA_MFA_ACR to the required assurance value. Set ID token lifetime to at most 900 seconds. Avoid logging callback query strings. The console exchanges an authorization code, checks the token signature against the realm keys and verifies issuer, audience, nonce, expiration and assurance level. Then it checks the pre-approved subject. Assign that immutable subject to a new account in the administrator form. Subject accounts have no local password. For recovery use your identity provider. The service does not create a hosted realm or self-register unknown identities.

Verify login, denied users, MFA, account removal, recovery and sign-out in a staging realm before production. The local login throttle applies per client host per process. A shared proxy address can group clients. Apply trusted proxy rate limiting at the edge for hosted deployments.

## Optional device enrollment

Create a unique agent identity and transfer its key privately. The existing /ingest API accepts authorized normalized events. For status only, separately run **python tools/device_health.py https://console.example --once** and enter the device key when prompted. Omit --once for periodic status. The tool sends only ready, partial, unavailable or paused. The server also sees the device alias, request metadata and arrival time. The console flags stale heartbeats after three minutes. No remote command execution or collection policy push is provided. Disable the device in the console to block future requests.

## Other platforms

On Linux, **python ops_platform.py --once** reads permitted error-level journal metadata. On macOS it checks the current user's diagnostic report directory for new reports without reading their contents. Run without --once for continuous polling. These experimental adapters use ~/.local/share/webloganalyzer/endpoint. They do not cover every operating system event and have not been validated on physical Linux or macOS endpoints. The mobile summary prototypes support managed viewer keys. The HTTPS web console remains the investigation interface. Browser notifications require an open console.
