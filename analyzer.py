"""Event-time correlation. Keep the strongest window per rule and entity."""
from collections import Counter, deque
import pandas as pd
from behavior import inspect_events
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
COLUMNS = "rule priority group entity events score threshold start end ips paths sources next_check risk technique confidence reason critical".split()


def prepare_events(df, deduplicate=True):
    """Collapse only identical normalized rows in this analysis, never the source."""
    repeated = df.duplicated(keep="first")
    return (df.loc[~repeated] if deduplicate else df).reset_index(drop=True), int(repeated.sum())


def strongest(stream, name, minimum, window, guard):
    """One entity in event order. Keep only the active window and winning endpoints."""
    queue, counts, addresses = deque(), Counter(), Counter()
    best = None
    sequence = name == "Success after failures"
    for stamp, position, action, value, ip in stream:
        while queue and stamp - queue[0][0] > window:
            _, _, old, addr = queue.popleft()
            for counter, key in ((counts, old), (addresses, addr)):
                counter[key] -= 1
                if not counter[key]:
                    del counter[key]
        queue.append((stamp, position, value, ip))
        counts[value] += 1
        addresses[ip] += 1
        if (sequence and action == "failure") or (guard and len(counts) < 2):
            continue
        score = len(counts) if name in DISTINCT else len(queue) - int(sequence)
        if score >= minimum and (not best or score > best[0]):
            best = score, queue[0][:2], (stamp, position), len(queue), len(addresses)
        if sequence:
            queue.clear()
            counts.clear()
            addresses.clear()
    return best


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
            stream = ((r.timestamp, i, r.action, getattr(r, distinct), r.ip)
                      for i, r in enumerate(group))
            best = strongest(stream, name, minimum, window, guard)
            if best:
                score, first, last, _, _ = best
                hits = group[first[1]:last[1] + 1]
                if matches is not None:
                    matches[name, entity] = {h.Index for h in hits}
                results.append(dict(rule=name, priority=priority, group=key, entity=entity,
                                    events=len(hits), score=score, threshold=minimum,
                                    start=hits[0].timestamp, end=hits[-1].timestamp,
                                    ips=len({h.ip for h in hits}), paths=len({h.url for h in hits if h.url}),
                                    sources=", ".join(sorted({h.source for h in hits})),
                                    next_check=advice, technique=ATTACK.get(name, ""),
                                    risk=risk(priority, score, minimum, len({h.ip for h in hits}))))
    for item in results:
        item.update(confidence="Indicator", reason="Rolling window", critical=False)
    if "criticality" in df:
        stream = df.reset_index(drop=True).rename_axis("line").reset_index().sort_values("timestamp", kind="stable")
        for item in inspect_events(stream.itertuples(index=False), minutes):
            lines = item.pop("lines")
            if matches is not None:
                matches[item["rule"],item["entity"]] = set(lines)
            results.append(item)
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
