# Web detection policy

In the private Operations Console, sign in as an administrator. Open **Detection policy**, select **Test policy** to preview the most recent 50 journal records excluding forwarded alerts, then **Save policy** to apply it to future processing. Review matches in the incident queue. Existing incidents remain unchanged.

| Logic | Example | Limits |
|---|---|---|
| Signature | Public IP, domain or SHA-256 watchlist | One entry per line. Use sha256: followed by 64 lowercase hex characters. The sender must put the digest alone in resource. No file is opened. |
| Behavior | Repeated MFA prompts and sensitive exports | Requires identity and application events with consistent aliases. |
| Threshold | Five HTTP 429 responses in 60 seconds | Per collector origin, asset and client IP. Shared proxies can combine users. |
| HTTP errors | Five combined 400, 405, 414, 431 or 505 responses in 60 seconds | Check client bugs and proxy limits. |
| HTTP sequence | Two distinct methods rejected with 405 before a different POST, PUT, PATCH or DELETE succeeds within 60 seconds | Same origin, asset, IP, account, session and path. The next success resets the sequence. A 2xx response alone cannot prove a change was made. |
| Correlation | Failed sign-ins, success, then a sensitive API or cloud action | Missing events can hide a stage. |
| Anomaly | Volume spikes relative to previous active minutes | Short statistical history. No long-term learned user profile. |

Supply a distinct asset per website. Missing aliases group together. The three HTTP checks are additional Operations Console checks. Responses come from logs. The service cannot see packets, reconstruct TLS or block traffic.

## Custom rule and scoped exclusion

Use the following [Sigma](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) subset against normalized WLA fields. Fields combine with AND. Lists combine with OR. String comparisons ignore case. Supported modifiers are contains, startswith and endswith. Omit filter and set condition to selection to remove the exception. The filter applies only to this rule. No regex, arbitrary expressions, wildcard matching or external code runs.

~~~yaml
title: Sensitive route denied
logsource: {product: wla}
detection:
  selection:
    source: access
    url|startswith: [/admin/, /billing/]
    status: [401, 403]
  filter:
    asset: training
  condition: selection and not filter
~~~

Test with a synthetic 403 for /admin/settings and repeat with asset training. Only the first should trigger this custom rule. The original event stays available. Scheduled analytics also support a suppression interval.

## External web findings

Approve a collector alias in web analytics and use its bearer credential on the private POST /ingest/security route. An upstream adapter must map an alert to this JSON shape. Choose a stable ID per sender and engine. Use pseudonyms and omit sensitive material from titles.

~~~json
{"engine":"Suricata","id":"lab-1","createdDateTime":"2026-01-01T10:00:00Z","ip":"192.0.2.8","title":"Synthetic web alert","severity":"High","asset":"shop"}
~~~

Supported labels are Microsoft (legacy default), Suricata, Snort, YARA, osquery, KQL, SPL and Sigma. These labels are claims by the approved sender. Only the mapped findings are ingested. Native rules, queries, executable files and packet captures are unsupported. No endpoint agent is installed. Use this route only for findings related to your web services.
