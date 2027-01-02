"""Shared worker and preview policy. No evaluation of user expressions."""
from collections import defaultdict, deque
from datetime import datetime, timedelta
from ipaddress import ip_address
import json
import re

import yaml

from analyzer import RULES, detect, prepare_events
from behavior import POLICY
from events import FIELDS, frame
from signals import volume_signal

LIMITS = {r[0]:r[4] for r in RULES}
NAMES = list(LIMITS)+[r[0] for r in POLICY.values()]
HTTP_LIMITS = {"HTTP method change after rejection": 2, "Repeated HTTP rate limits": 5, "Repeated HTTP protocol errors": 5}
DEFAULT = dict(disabled=[],thresholds={},sigma="",indicators=[])


def validate(config):
    if set(config) != set(DEFAULT):
        raise ValueError("Expected disabled, thresholds, sigma and indicators")
    disabled, limits = config["disabled"],config["thresholds"]
    if not isinstance(disabled,list) or any(name not in NAMES + list(HTTP_LIMITS) for name in disabled):
        raise ValueError("Unknown rule")
    if not isinstance(limits,dict) or any(k not in LIMITS | HTTP_LIMITS or type(v)!=int or not 1<=v<=100 for k,v in limits.items()):
        raise ValueError("Use core thresholds from 1 to 100")
    indicators = config["indicators"]
    if not isinstance(indicators,list) or len(indicators)>1000:
        raise ValueError("Up to 1000 indicators")
    for value in indicators:
        if not isinstance(value,str) or len(value)>253:
            raise ValueError("Invalid indicator")
        if re.fullmatch("sha256:[0-9a-f]{64}",value):
            continue
        try:
            ip = ip_address(value)
        except ValueError:
            if not re.fullmatch(r"(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}",value):
                raise ValueError("Invalid domain")
        else:
            if str(ip)!=value or not ip.is_global or ip.is_multicast:
                raise ValueError("Use canonical public IPs")
    raw = config["sigma"]
    if not isinstance(raw,str) or len(raw)>4096:
        raise ValueError("Invalid Sigma size")
    if not raw.strip():
        return None
    # JSON is also YAML. Reject aliases, duplicate keys and extra operators.
    if any(isinstance(t,(yaml.tokens.AnchorToken,yaml.tokens.AliasToken)) for t in yaml.scan(raw)):
        raise ValueError("Aliases unsupported")
    class Unique(yaml.SafeLoader):
        def construct_mapping(self,node,deep=False):
            result = super().construct_mapping(node,deep)
            if len(result)!=len(node.value):
                raise ValueError("Duplicate key")
            return result
    loader = Unique(raw)
    try:
        rule = loader.get_single_data()
    finally:
        loader.dispose()
    if set(rule)!={"title","logsource","detection"} or not re.fullmatch(r"[\w .-]{1,80}",rule["title"]):
        raise ValueError("Invalid Sigma header")
    d = rule["detection"]
    if rule["logsource"]!={"product":"wla"} or not isinstance(d,dict):
        raise ValueError("Expected normalized WLA selection")
    filtered = "filter" in d
    expected = {"selection","condition"} | ({"filter"} if filtered else set())
    if set(d)!=expected or d["condition"]!=("selection and not filter" if filtered else "selection"):
        raise ValueError("Unsupported condition")
    for name in expected-{"condition"}:
        fields=d[name]
        if not fields or not isinstance(fields,dict):
            raise ValueError("Expected selection mapping")
        for key,value in fields.items():
            field,sep,modifier = key.partition("|")
            if field not in FIELDS or (sep and modifier not in ("contains","startswith","endswith")):
                raise ValueError("Unsupported field or modifier")
            values=value if isinstance(value,list) else [value]
            if not 1<=len(values)<=32:
                raise ValueError("Expected 1-32 alternatives")
            for v in values:
                if type(v) not in (str,int) or re.search(r"[?*\\]",str(v)) or (sep and not isinstance(v,str)) or not str(v).strip():
                    raise ValueError("Expected literal values")
    return rule


def matches(row,fields):
    for key,value in fields.items():
        field,_,op=key.partition("|")
        actual=str(row.get(field,"")).casefold()
        compare={"":actual.__eq__, "contains":actual.__contains__,
                 "startswith":actual.startswith,"endswith":actual.endswith}[op]
        values=value if isinstance(value,list) else [value]
        if not any(compare(str(v).casefold()) for v in values):
            return False
    return True


def method_changes(rows,config):
    """Track distinct rejected methods before a successful write on the same path."""
    rule="HTTP method change after rejection"
    if rule in config["disabled"]:
        return
    minimum=config["thresholds"].get(rule,HTTP_LIMITS[rule])
    prior={}
    for row in rows:
        if row["source"]!="access":
            continue
        key=tuple(row.get(k,"") for k in ("_origin","asset","ip","account","session_id","url"))
        now=datetime.fromisoformat(row["timestamp"])
        if row["status"]==405:
            prior.setdefault(key,{})[row["method"]]=(now,row)
        elif key in prior and 200<=row["status"]<300:
            history=prior.pop(key)
            if row["method"] not in ("POST","PATCH","PUT","DELETE"):
                continue
            valid=[r for method,(t,r) in history.items() if method!=row["method"]
                   and t<now<=t+timedelta(seconds=60)]
            if len(valid)>=minimum:
                records=sorted(valid,key=lambda r:r["timestamp"])+[row]
                ids=[r["_record"] for r in records if "_record" in r]
                yield dict(rule=rule,group="ip",entity=row["ip"],origin=key[0],asset=key[1],
                           priority="Medium",start=records[0]["timestamp"],end=row["timestamp"],
                           threshold=minimum,events=len(records),evidence_ids=ids,
                           reason=f"{len(valid)} distinct methods returned 405 before a successful {row['method']} on the same path. Check client fallback and authorization.")


def http_sequences(rows,config):
    """Count qualifying responses in one minute within a single feed, site and client."""
    queues={}
    seen=set()
    for row in rows:
        if row["source"]!="access" or row["status"] not in (400,405,414,431,505,429):
            continue
        rule="Repeated HTTP rate limits" if row["status"]==429 else "Repeated HTTP protocol errors"
        if rule in config["disabled"]:
            continue
        key=(rule,row.get("_origin",""),row.get("asset",""),row["ip"])
        ref=(key,row.get("event_id") or tuple(row.get(k) for k in FIELDS))
        if ref in seen:
            continue
        seen.add(ref)
        now=datetime.fromisoformat(row["timestamp"])
        limit=config["thresholds"].get(rule,HTTP_LIMITS[rule])
        q=queues.setdefault(key,deque())
        while q and now-q[0][0]>timedelta(seconds=60):
            q.popleft()
        q.append((now,row))
        if len(q)==limit:
            ids=[r["_record"] for _,r in q if "_record" in r]
            yield dict(rule=rule,group="ip",entity=row["ip"],origin=key[1],asset=key[2],
                       start=q[0][1]["timestamp"],end=row["timestamp"],priority="Medium",
                       events=limit,threshold=limit,**({"evidence_ids":ids} if ids else {}),
                       reason=f"{limit} responses in 60 seconds. HTTP statuses {sorted({r['status'] for _,r in q})}. Check client retries and proxy configuration.")


def correlation_row(event, origin, record_id):
    """Use journal identity only for sources that deduplicate retries at intake."""
    event=dict(event,_origin=origin,_record=record_id)
    if origin.startswith(("agent/", "aws/", "azure/", "gcp/")):
        # Each stored row already has a unique source-scoped reference. Keep
        # the internal key out of the original evidence and analyst reports.
        return dict(event, event_id=str(record_id))
    return event


def account_chains(df, config):
    """Correlate strictly ordered stages on deduplicated event time."""
    base = "Success after failures"
    if base in config["disabled"]:
        return
    minimum = config["thresholds"].get(base, LIMITS[base])
    span = timedelta(minutes=5)
    failures, logins = {}, {}
    for event in df.itertuples():
        account, now = event.account, event.timestamp
        if not account:
            continue
        if event.source == "auth" and event.action == "failure":
            if account not in failures:
                failures[account] = deque(maxlen=minimum)
            failures[account].append(now)
        elif event.source == "auth" and event.action == "success":
            logins.pop(account, None)
            prior = failures.pop(account, ())
            if len(prior) == minimum and now-prior[0] <= span and prior[-1] < now:
                logins[account] = prior[0], now
        elif (account in logins and event.source in ("api", "cloud") and
              event.action in ("role_change", "export", "sensitive_read")):
            first, login = logins[account]
            if login < now <= login+span:
                yield dict(rule="Failed sign-ins to sensitive activity", group="account",
                           priority="Critical", entity=account, start=first.isoformat(),
                           end=now.isoformat(), login=login.isoformat(), threshold=minimum,
                           reason=f"At least {minimum} failures within five minutes before sign-in, "
                                  f"then {event.action} within five minutes. Verify the session and approval.")


def consolidate(results, rows):
    """Keep distinct sources separate. Merge only identical sets of journal records."""
    core={f["entity"]:f for f in results if f["rule"]=="Rate limits"}
    if not core:
        return results
    limits=defaultdict(list)
    for row in rows:
        if row["source"]=="access" and row.get("status")==429:
            limits[row["ip"]].append(row)
    merged=set()
    for alert in results:
        if alert["rule"]!="Repeated HTTP rate limits" or not alert.get("evidence_ids"):
            continue
        match=core.get(alert["entity"])
        if not match or match["events"]!=alert["events"]:
            continue
        start,end=(datetime.fromisoformat(match[k]) for k in ("start","end"))
        if start!=datetime.fromisoformat(alert["start"]) or end!=datetime.fromisoformat(alert["end"]):
            continue
        ids=[r.get("_record") for r in limits[alert["entity"]]
             if start<=datetime.fromisoformat(r["timestamp"])<=end]
        if None not in ids and sorted(alert["evidence_ids"])==sorted(ids):
            alert["linked_rules"]=[match["rule"]]
            alert["reason"]+=" The core Rate limits rule matched these same requests."
            merged.add(alert["entity"])
    return [f for f in results if f["rule"]!="Rate limits" or f["entity"] not in merged]


def evaluate(rows,config,window_start=None):
    sigma = validate(config)
    df,_ = prepare_events(frame(rows, include_id=True))
    window = df if window_start is None else df[df.timestamp>=window_start]
    found = detect(window,thresholds={k:v for k,v in config["thresholds"].items() if k in LIMITS},varied_paths=True)
    results = [f for f in json.loads(found.to_json(orient="records",date_format="iso"))
               if f["rule"] not in config["disabled"]]
    results.extend(account_chains(df, config))
    identities = {}
    indicators = set(config["indicators"])
    ordered=sorted(rows,key=lambda r:r["timestamp"])
    results.extend(method_changes(ordered,config))
    results.extend(http_sequences(ordered,config))
    for row in ordered:
        stamp = row["timestamp"]
        def add(rule,entity,reason,priority="High"):
            results.append(dict(rule=rule,priority=priority,entity=entity,end=stamp,reason=reason))
        if sigma and matches(row,sigma["detection"]["selection"]) and not (
                "filter" in sigma["detection"] and matches(row,sigma["detection"]["filter"])):
            add("Sigma / "+sigma["title"],row["ip"],"Normalized selection matched","Medium")
        for value in (row["ip"],row.get("resource","").lower().rstrip(".")):
            if value in indicators:
                add("Watchlist match",value,"Exact local indicator match","Medium")
        digest=row.get("resource","").lower()
        if re.fullmatch("[0-9a-f]{64}",digest) and "sha256:"+digest in indicators:
            results.append(dict(rule="SHA-256 watchlist match",group="ip",entity=row["ip"],
                                priority="High",start=stamp,end=stamp,reason="Reported resource hash matched "+digest,
                                evidence_ids=[row["_record"]] if "_record" in row else []))
        account = row["account"]
        if not account:
            continue
        if row["source"]=="auth" and row["action"]=="success":
            identities[account]=stamp
        elif row["source"] in ("api","cloud") and row["action"] in ("role_change","export","sensitive_read") and account in identities:
            start = identities[account]
            if (datetime.fromisoformat(stamp)-datetime.fromisoformat(start)).total_seconds()<=300:
                add("Sign-in then sensitive operation",account,start+" followed by "+row["action"])
    for field in ("account","device","asset"):
        for value,group in df[df[field]!=""].groupby(field):
            signal = volume_signal(group.groupby(group.timestamp.dt.floor("min")).size())
            if signal and signal["unusual"]:
                results.append(dict(rule="Volume spike / "+field,entity=value,priority="Medium",
                                    end=group.timestamp.max().isoformat(),reason=signal))
    return consolidate(results,ordered)
