"""Shared worker and preview policy. No evaluation of user expressions."""
from collections import deque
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
DEFAULT = dict(disabled=[],thresholds={},sigma="",indicators=[])


def validate(config):
    if set(config) != set(DEFAULT):
        raise ValueError("Expected disabled, thresholds, sigma and indicators")
    disabled, limits = config["disabled"],config["thresholds"]
    if not isinstance(disabled,list) or any(name not in NAMES for name in disabled):
        raise ValueError("Unknown rule")
    if not isinstance(limits,dict) or any(k not in LIMITS or type(v)!=int or not 1<=v<=100 for k,v in limits.items()):
        raise ValueError("Use core thresholds from 1 to 100")
    indicators = config["indicators"]
    if not isinstance(indicators,list) or len(indicators)>1000:
        raise ValueError("Up to 1000 indicators")
    for value in indicators:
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
    if rule["logsource"]!={"product":"wla"} or set(d)!={"selection","condition"} or d["condition"]!="selection":
        raise ValueError("Only normalized WLA selections supported")
    fields = d["selection"]
    if not fields or not isinstance(fields,dict):
        raise ValueError("Expected selection mapping")
    for key,v in fields.items():
        if key not in FIELDS or type(v) not in (str,int) or re.search(r"[?*\\]",str(v)):
            raise ValueError("Only exact scalar comparisons")
    return rule


def correlation_row(event, origin, record_id):
    """Use journal identity only for sources that deduplicate retries at intake."""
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


def evaluate(rows,config,window_start=None):
    sigma = validate(config)
    df,_ = prepare_events(frame(rows, include_id=True))
    window = df if window_start is None else df[df.timestamp>=window_start]
    found = detect(window,thresholds=config["thresholds"],varied_paths=True)
    results = [f for f in json.loads(found.to_json(orient="records",date_format="iso"))
               if f["rule"] not in config["disabled"]]
    results.extend(account_chains(df, config))
    identities = {}
    indicators = set(config["indicators"])
    for row in sorted(rows,key=lambda r:r["timestamp"]):
        stamp = row["timestamp"]
        def add(rule,entity,reason,priority="High"):
            results.append(dict(rule=rule,priority=priority,entity=entity,end=stamp,reason=reason))
        if sigma and all(str(row.get(k,"")).casefold()==str(v).casefold()
                         for k,v in sigma["detection"]["selection"].items()):
            add("Sigma / "+sigma["title"],row["ip"],"Normalized selection matched","Medium")
        for value in (row["ip"],row.get("resource","").lower().rstrip(".")):
            if value in indicators:
                add("Watchlist match",value,"Exact local indicator match","Medium")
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
    return results
