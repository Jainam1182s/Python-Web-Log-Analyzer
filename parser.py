"""Read Common and Combined access logs from disk or an upload."""
from ipaddress import ip_address
from pathlib import Path
import re

import pandas as pd

LINE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<request>[^"]+)" (?P<status>[1-5]\d\d) (?P<size>\d+|-)(?:\s|$)'
)


def parse_log_line(line):
    match = LINE.match(line.strip())
    if not match:
        return None
    row = match.groupdict()
    try:
        row["ip"] = str(ip_address(row["ip"]))
        method, target, protocol = row["request"].split()
    except ValueError:
        return None
    if not protocol.startswith("HTTP/"):
        return None
    row.update(method=method, url=target.split("?", 1)[0], protocol=protocol)
    del row["request"]  # keep query strings out of tables and downloads
    return row


def parse_log_file(source):
    if isinstance(source, (str, Path)):
        with open(source, encoding="utf-8", errors="replace") as stream:
            return parse_log_file(stream)
    rows = []
    total = 0
    for total, line in enumerate(source, 1):
        if isinstance(line, bytes):
            line = line.decode("utf-8", errors="replace")
        record = parse_log_line(line)
        if record:
            rows.append(record)
    df = pd.DataFrame(rows, columns="timestamp ip method url status size protocol".split())
    df["timestamp"] = pd.to_datetime(
        df.timestamp, format="%d/%b/%Y:%H:%M:%S %z", errors="coerce", utc=True
    )
    df = df.dropna().sort_values("timestamp", kind="stable").reset_index(drop=True)
    for column in ["status", "size"]:
        df[column] = pd.to_numeric(df[column], errors="coerce").fillna(0)
    df.attrs["skipped"] = total - len(df)
    return df
