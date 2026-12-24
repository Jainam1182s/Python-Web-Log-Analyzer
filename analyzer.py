"""Event-time correlation. Keep the strongest window per rule and entity."""
from collections import Counter, deque
import pandas as pd
from triage import EXTRA, DISTINCT, ATTACK, risk

# name, source, matching values, group key, threshold, priority, next check
RULES = [
    ("Repeated denials", "access", [401, 403], "ip", 5, "Medium",
     "Check the identity provider and application logs. HTTP 200 alone cannot confirm a login."),
    ("Missing paths", "access", [404], "ip", 8, "Low",
     "Compare requested paths with broken links and crawler activity."),
    ("Server errors", "access", [500, 502, 503, 504], "url", 3, "Medium",
     "Check the service error log and recent releases for this path."),
    ("Account failures", "auth", ["failure"], "account", 3, "Medium",
     "Compare the source addresses with the account's usual activity."),
    ("Success after failures", "auth", ["failure", "success"], "account", 3, "High",
     "Verify the successful sign-in with the account owner and check MFA and session records."),
    ("Firewall denials", "firewall", ["deny"], "ip", 4, "Medium",
     "Review the matching policy and confirm whether this client should have access."),
    ("Application errors", "app", ["error"], "session_id", 3, "Medium",
     "Trace the session through application logs and check for a service regression."),
    ("Session IP changes", "*", [], "session_id", 2, "Medium",
     "Verify device continuity. Mobile network changes and proxies can change a client IP."),
] + EXTRA
COLUMNS = "rule priority group entity events score threshold start end ips paths sources next_check risk technique".split()


def prepare_events(df, deduplicate=True):
    """Collapse only identical normalized rows in this analysis, never the source."""
    repeated = df.duplicated(keep="first")
    return (df.loc[~repeated] if deduplicate else df).reset_index(drop=True), int(repeated.sum())


def detect(df, minutes=5, thresholds=None, *, matches=None, varied_paths=False):
    if not 1 <= minutes <= 60:
        raise ValueError("Use a window of 1 to 60 minutes")
    window = pd.Timedelta(minutes=minutes)
    results = []
    records = list(df.reset_index(drop=True).sort_values("timestamp", kind="stable").itertuples(index=True))
    for name, source, values, key, default, priority, advice in RULES:
        minimum = (thresholds or {}).get(name, default)
        if not isinstance(minimum, int) or not 1 <= minimum <= 100:
            raise ValueError("Invalid threshold")
        groups = {}
        for r in records:
            entity = getattr(r, key)
            if not entity or (source != "*" and r.source != source):
                continue
            if values and (r.status if source == "access" else r.action) not in values:
                continue
            groups.setdefault(entity, []).append(r)
        for entity, group in groups.items():
            guard = varied_paths and name == "Missing paths"
            distinct = "url" if guard else DISTINCT.get(name, "ip")
            queue, ips, best = deque(), Counter(), None
            for i, r in enumerate(group):
                while queue and r.timestamp - queue[0].timestamp > window:
                    old = queue.popleft()
                    ips[getattr(old, distinct)] -= 1
                    if not ips[getattr(old, distinct)]:
                        del ips[getattr(old, distinct)]
                if name == "Success after failures":
                    if r.action == "failure":
                        queue.append(r)
                        ips[getattr(r, distinct)] += 1
                        continue
                    score = len(queue)
                    if score >= minimum and (best is None or score > best[0]):
                        best = score, i - score, i
                    queue.clear()
                    ips.clear()
                    continue
                queue.append(r)
                ips[getattr(r, distinct)] += 1
                if guard and len(ips) < 2:
                    continue
                score = len(ips) if name in DISTINCT else len(queue)
                if score >= minimum and (best is None or score > best[0]):
                    best = score, i + 1 - len(queue), i
            if best:
                score, first, last = best
                hits = group[first:last + 1]
                if matches is not None:
                    matches[name, entity] = {h.Index for h in hits}
                results.append(dict(rule=name, priority=priority, group=key, entity=entity,
                                    events=len(hits), score=score, threshold=minimum,
                                    start=hits[0].timestamp, end=hits[-1].timestamp,
                                    ips=len({h.ip for h in hits}), paths=len({h.url for h in hits if h.url}),
                                    sources=", ".join(sorted({h.source for h in hits})),
                                    next_check=advice, technique=ATTACK.get(name, ""),
                                    risk=risk(priority, score, minimum, len({h.ip for h in hits}))))
    rank = {"High": 0, "Medium": 1, "Low": 2}
    return pd.DataFrame(sorted(results, key=lambda a: (rank[a["priority"]], -a["risk"])), columns=COLUMNS)


def context(df, alert, minutes):
    """Include directly linked account/session events as context, even across IPs."""
    margin = pd.Timedelta(minutes=minutes)
    near = df[df.timestamp.between(alert.start - margin, alert.end + margin)]
    direct = near[near[alert.group] == alert.entity]
    linked = near[alert.group] == alert.entity
    for field in ("account", "session_id"):
        linked |= near[field].isin(set(direct[field]) - {""})
    return near[linked]
