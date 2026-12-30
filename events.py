"""Normalize CLF, Combined, and an allow-listed JSON Lines envelope."""
from cloud_events import project
from datetime import datetime, timezone
from ipaddress import ip_address
import json
import re

import pandas as pd

ACCESS = re.compile(
    r'(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+) (HTTP/[\d.]+)" ([1-5]\d\d) (\d+|-)(?:\s|$)'
)
ACTIONS = {"auth": ("failure", "success"), "firewall": ("deny", "allow"),
           "app": ("error", "ok"), "access": ("request",)}
FIELDS = "timestamp source ip account session_id action method url status size protocol".split()


# Accept sanitized JSON exports, never arbitrary provider payloads.
BASE_FIELDS = FIELDS.copy()
EXTRA_FIELDS = "provider device country geo privileged asset criticality resource records".split()
FIELDS += EXTRA_FIELDS
ACTIONS.update(auth=("failure","success","mfa","reset"), waf=("sqli","xss","traversal","upload"),
               api=("request","denied","invalid_token","download","export"),
               cloud=("role_change","export","sensitive_read","download"), dns=("query","blocked"))
PROVIDERS = {"identity":"auth","windows":"auth","linux":"auth","gateway":"api"}


def enrich(data, row):
    provider = data.get("provider") or data["source"]
    if provider not in ACTIONS and provider not in PROVIDERS:
        raise ValueError("Unknown provider")
    if PROVIDERS.get(provider,provider)!=row["source"]:
        raise ValueError("Provider mismatch")
    row["provider"] = provider
    for key in ("device","asset","resource"):
        value = data.get(key,"")
        if not re.fullmatch(r"[\w@.+:-]{0,128}",value):
            raise ValueError("Expected alias")
        row[key] = value
    row["country"] = data.get("country","")
    if not re.fullmatch("[A-Z]{2}|",row["country"]):
        raise ValueError("Invalid country")
    if data.get("geo"):
        lat,lon = map(float,data["geo"].split(","))
        if not (-90<=lat<=90 and -180<=lon<=180):
            raise ValueError("Invalid coordinates")
        row["geo"] = f"{lat},{lon}"
    row["privileged"] = int(data.get("privileged") in (1,True))
    row["criticality"] = data.get("criticality") or "standard"
    if row["criticality"] not in ("standard","critical"):
        raise ValueError("Unknown criticality")
    for name in ("records","size"):
        if name=="size" and row["source"]=="access":
            continue
        value = data.get(name,0)
        if type(value) is not int or not 0 <= value <= 2**63-1:
            raise ValueError("Invalid counter")
        row[name] = value


def normalize(line, *, track_id=False, parse_ip=ip_address):
    if isinstance(line, bytes):
        line = line.decode("utf-8", errors="replace")
    line = line.strip()
    if len(line) > 65536:
        raise ValueError("Oversize record")
    if line.startswith("{"):
        data = json.loads(line)
        if not isinstance(data, dict):
            raise ValueError("Expected object")
        if "source" not in data:
            data = project(data)
        time = datetime.fromisoformat(data["timestamp"].replace("Z", "+00:00"))
    else:
        match = ACCESS.match(line)
        if not match:
            raise ValueError("Unsupported format")
        ip, user, stamp, method, url, proto, status, size = match.groups()
        time = datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z")
        data = dict(source="access", ip=ip, account=user, method=method,
                    url=url, protocol=proto, status=int(status), size=int(size.replace("-", "0")))
    if time.tzinfo is None or not 1700 <= time.year <= 2250:
        raise ValueError("Expected timestamp with UTC offset")
    source = PROVIDERS.get(data["source"], data["source"])
    if data["source"] == "windows" and "event_code" in data:
        data["action"] = {4624:"success",4625:"failure"}[int(data["event_code"])]
    action = data.get("action", "request")
    if action not in ACTIONS[source]:
        raise ValueError("Unknown action")
    row = dict.fromkeys(FIELDS, "")
    row.update(timestamp=time.astimezone(timezone.utc).isoformat(timespec="milliseconds"),
               source=source, ip=str(parse_ip(data["ip"])), action=action,
               status=0, size=0)
    for key in ("account", "session_id"):
        value = data.get(key, "")
        if value != "" and value != "-":
            if not re.fullmatch(r"[\w@.+:-]{1,128}", value):
                raise ValueError("Expected pseudonymous identifier")
            row[key] = value
    if source == "auth" and not row["account"]:
        raise ValueError("Missing account")
    if source == "access":
        if type(data["status"]) is not int or not 100 <= data["status"] <= 599:
            raise ValueError("Invalid status")
        path = data["url"].split("?")[0].split("#")[0]
        if any(ord(c) < 32 for c in path) or not path.startswith("/") or len(path) > 4096:
            raise ValueError("Expected path")
        method = data.get("method", "GET")
        if not re.fullmatch("[A-Z]{1,24}", method):
            raise ValueError("Invalid method")
        row.update(method=method, url=path, status=data["status"],
                   size=min(max(int(data.get("size", 0)), 0), 2**63-1),
                   protocol=data.get("protocol", "") if match_protocol(data) else "")
    enrich(data,row)
    if track_id:
        event_id = data.get("event_id", "")
        if not re.fullmatch(r"[a-zA-Z0-9_.:-]{0,128}", event_id):
            raise ValueError("Invalid event ID")
        row["event_id"] = event_id
    return row


def match_protocol(data):
    return re.fullmatch(r"HTTP/[\d.]+", data.get("protocol", ""))


def parse_log_line(line):
    try:
        return normalize(line)
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        return None


def frame(rows, skipped=0, *, include_id=False):
    columns = FIELDS + ["event_id"] if include_id else FIELDS
    df = pd.DataFrame(rows, columns=columns).fillna("")
    df["timestamp"] = pd.to_datetime(df.timestamp, utc=True, format="ISO8601")
    df = df.sort_values("timestamp", kind="stable").reset_index(drop=True)
    df.attrs["skipped"] = skipped
    return df


MAX_LINE = 65536


def bounded_lines(stream):
    while raw := stream.readline(MAX_LINE + 2):
        if len(raw.rstrip(b"\r\n")) > MAX_LINE or (len(raw) > MAX_LINE and not raw.endswith(b"\n")):
            while raw and not raw.endswith(b"\n"):
                raw = stream.readline(MAX_LINE)
            yield None
            continue
        yield raw
