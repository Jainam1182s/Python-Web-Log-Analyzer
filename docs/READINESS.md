# Deployment and recovery checklist

**Decision** Keep the public site synthetic. Use the desktop on loopback. Limit the team console to a supervised pilot with one organization per installation. This checklist records engineering work and outstanding validation. It does not certify a hosted service.

## Architecture and trust boundaries

```text
GitHub Pages → browser memory → synthetic reports
Authorized files → dashboard → scoped analysis, saved reviews and reports
Verified web feed → receiver → private storage → optional local importer
Approved collector → HTTPS proxy → console → journal → worker → incidents
                                      ↓                           ↓
                                  access registry          analyst review
```

The desktop and team console are separate processes. Settings in one do not silently change the other. The private agent shares only opted-in summaries through a separate service. No background operating system collection is required.

| Asset or risk | Safeguard | Residual obligation |
|---|---|---|
| Forged or missing records | Collector authorization, stable IDs, evidence signatures, queue and silence checks | Verify source identity and reconcile rotation gaps. Signatures cannot prove upstream truth or prevent deletion. |
| Stolen credentials | Revocation, expiration, role checks and session-only human access for team Compose | Enforce organizational MFA, test removal and review recovery administrators. |
| Exposure of private data | Dashboard masking, restricted evidence routes and synthetic public site | Encrypt volumes, backups and exports. Treat IPs, aliases, paths and notes as sensitive. |
| Resource exhaustion | Body limits, authenticated request budgets and bounded processing windows | Restrict ingress, monitor free space and queue depth, and rate-limit anonymous traffic at the edge. |
| Recovery from an old registry | Restore into a new folder with managed accounts disabled and sessions removed | Review membership against current approvals. Rotate externally configured keys separately. |

### Data model

The private team journal is SQLite even if the desktop uses PostgreSQL. Journal events carry source references and authenticated normalized data. Alerts store fingerprints and details. Reviews link by incident ID. Signals, traffic and suppression support analytics. State stores processing positions and policy. Reports, audit and outbox support summaries, accountability and delivery. A separate access database stores members, sessions and access history. Before opening an older journal, take a backup. The unnumbered schema migrates transactionally on first open. A newer schema is refused. Roll back using a separate pre-upgrade backup and the matching code.

## Run a controlled pilot

1. For a clean desktop checkout use Python 3.11 and `python install.py`. Run the displayed dashboard command. Choose **Help me choose a source**. Verify import counts and timestamps with a small approved file before enabling live feeds.
2. For a team installation follow [team setup](TEAM.md). Keep secrets outside Git. Use a fresh recovery administrator, strong evidence key and a unique encrypted volume. Bring up the proxy only behind restricted access. Never expose Streamlit directly.
3. From a private terminal with the team environment loaded, set `WLA_SESSION_ONLY=1` and `WLA_REQUESTS_PER_MINUTE=600` and run `python tools/pilot_check.py`. This checks settings locally. Team Compose requires sessions for bootstrap human keys and defaults to 600 requests per identity per process per minute. Use POST /identity/login before calling protected human routes. Managed viewer summary tokens and collector intake remain supported. Throttling returns 429. Pause and retry using unchanged event IDs. Login limits are separate.
4. Use the [access guide](ACCESS.md) for sign-in and offboarding. Test the real provider, recovery accounts, role changes, lost devices, sign-out and session revocation in staging. Never paste keys into a public issue.
5. Run `python -W error release.py`, the two [database tests](validation.md), `python -m tests.test_accuracy` and `python benchmark.py`. Run `python tools/pilot_check.py --seconds 60` for disposable concurrent intake and retry checks. Use 259200 seconds only on a dedicated test host with ample private storage. This local rehearsal does not replace an end-to-end 72-hour run through HTTPS, including outages, rotations and restarts.

## Disaster recovery

The console button backs up only the journal. For offline recovery of both databases, stop all writers after the console has initialized both files. Use private encrypted storage outside the repository. Keep the original evidence key, external configuration and upstream stores separately. The commands below require the evidence key in the environment and fresh destinations with existing parent folders.

```text
python ops_recovery.py backup /private/operations /vault/pilot-copy
python ops_recovery.py restore /vault/pilot-copy /private/rehearsal
```

The tool checks the two-file seal and evidence integrity. It does not encrypt files. The restored copy has no active sessions or usable managed credentials. Reissue keys or renew approved SSO accounts. Keep delivery destinations disconnected during rehearsal to prevent resending queued notifications. Compare event and review counts, check policy, export a known incident and verify the last processed ID. Reconcile missed intake before switching WLA_HOME. Preserve the previous deployment for rollback.

## Phase status and acceptance

| Phases | Implemented | Still to verify |
|---|---|---|
| 1–6 Product | Reviewed entry points, simplified sidebar, guided source choice, settings links, role navigation and workspace names | Test first use with people outside the project. |
| 7–12 Investigation | Group identical HTTP rate evidence, preserve other cases, explain evidence scope in timeline and reports, test 43 checks | Measure false positives with approved representative traffic. |
| 13–18 Security | Session and role controls, request limits, default live masking, journal migration and offline recovery | Real MFA, storage controls, independent recovery with external configuration and off-site media. |
| 19–21 Deployment | Hardened team Compose, concurrent retry rehearsal and isolated installer | Full HTTPS endurance test, clean machines per OS, signed distribution. |
| 22–23 Presentation | Synthetic demo, mobile layouts, keyboard focus, reduced motion and updated documentation | Manual screen-reader and device checks. |
| 24 Independent assessment | Review scope and evidence checklist below | An independent reviewer has not assessed this build. |

Before opening customer access, record the commit, environment, expected versus observed results, issue owner and retest date. Require passing automated tests, no unresolved critical findings, authorization tests for every protected route, recovery evidence and a sustained 72-hour run with reconciled counts. Request independent review against [OWASP ASVS](https://asvs.owasp.org/) for authentication, authorization, untrusted input, data protection and deployment. Resolve licensing and distribution decisions separately.

## Troubleshooting and contributions

- Empty queue — verify source approval, UTC range, worker heartbeat, pending count and rejected batches. A website URL alone cannot provide server logs.
- Access denied — check the selected role, session expiry and issuer settings. Sign in again instead of sharing administrator credentials.
- Failed recovery — preserve the original files. Check the key, file pair, free space and schema. Never replace the active journal with an unverified copy.
- For changes, include a synthetic positive and negative fixture, run the release checks and describe migration or privacy effects. Keep logs, private keys and generated databases out of commits.
