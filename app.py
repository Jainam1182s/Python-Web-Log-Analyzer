from pathlib import Path

import streamlit as st

from analyzer import detect
from parser import parse_log_file

st.set_page_config(page_title="Access log triage", layout="wide")
st.title("Access log triage")
upload = st.sidebar.file_uploader("Common or Combined access log", type=["log", "txt"])
st.sidebar.caption("Use sanitized data. IPs and paths remain visible.")
sample = Path(__file__).parent / "sample.log"
if upload is None:
    st.info("Synthetic incident  /  Investigate the response after five denials from 192.0.2.42.")
else:
    upload.seek(0)
df = parse_log_file(upload if upload is not None else sample)
st.caption(f"UTC  /  {len(df):,} valid requests  /  {df.attrs['skipped']:,} lines skipped")
if df.empty:
    st.warning("No valid requests. Check the timestamp and HTTP request format.")
    st.stop()

alerts = detect(df)
for col, label, value in zip(st.columns(4),
        ["Source IPs", "Client errors", "Server errors", "Findings"],
        [df.ip.nunique(), df.status.between(400, 499).sum(), (df.status >= 500).sum(), len(alerts)]):
    col.metric(label, int(value))

st.subheader("Findings")
st.caption("Per IP in five minutes, flag 5+ denials (401/403) or 8+ missing paths (404). "
           "Only the busiest window per rule is shown. Repeated paths count.")
if alerts.empty:
    st.success("No threshold reached.")
else:
    st.dataframe(alerts, hide_index=True, width="stretch")
    st.download_button("Export findings", alerts.to_json(orient="records", date_format="iso"),
                       "findings.json", "application/json")

source = st.selectbox("Investigate a source", ["All"] + sorted(df.ip.unique()))
view = df if source == "All" else df[df.ip == source]
st.caption("Check authentication logs before inferring login success from HTTP 200.")
events, trends = st.tabs(["Request timeline", "Traffic profile"])
with events:
    codes = st.multiselect("HTTP status", sorted(view.status.unique()))
    rows = view[view.status.isin(codes)] if codes else view
    st.dataframe(rows, hide_index=True, width="stretch")
with trends:
    st.write("Requests by active minute (UTC)")
    st.bar_chart(view.timestamp.dt.floor("min").value_counts().sort_index())
    for col, name, key in zip(st.columns(3), ["Status", "Top paths", "Top IPs"], ["status", "url", "ip"]):
        col.write(name)
        col.dataframe(view[key].value_counts().head(10).rename("Requests"))

