"""Summarize the busiest qualifying five-minute window per rule and IP."""
import pandas as pd


def detect(df):
    findings = []
    for rule, mask, minimum in [
        ("Repeated denials", df.status.isin([401, 403]), 5),
        ("Missing paths", df.status.eq(404), 8),
    ]:
        for ip, group in df[mask].sort_values("timestamp").groupby("ip"):
            counts = group.set_index("timestamp").status.rolling("5min", closed="both").count()
            end = counts.idxmax()
            hits = group[group.timestamp.between(end - pd.Timedelta(minutes=5), end)]
            if len(hits) >= minimum:
                findings.append(dict(rule=rule, ip=ip, events=len(hits),
                                     start=hits.timestamp.min(), end=end,
                                     paths=hits.url.nunique()))
    return pd.DataFrame(findings, columns="rule ip events start end paths".split())
