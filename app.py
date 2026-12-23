from pathlib import Path

import pandas as pd
import streamlit as st

from analyzer import RULES, context, detect
from collector import LIMIT, recent
from parser import parse_log_file

ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title="Log triage", layout="wide")
st.title("Security event triage")
mode = st.sidebar.radio("Data source", ["Mixed sample", "Access sample", "Upload", "Live SQLite", "Historical replay"])
if mode == "Historical replay":
    from historical import show_replay
    show_replay()
    st.stop()
upload = None
if mode == "Upload":
    upload = st.sidebar.file_uploader("Access logs or JSON Lines", type=["log", "txt", "jsonl"],
                                      accept_multiple_files=True)
    st.sidebar.caption("Processed in memory. Use sanitized records only.")
if mode == "Live SQLite":
    st.sidebar.caption(f"Refresh every 3 seconds. Last {LIMIT:,} arrivals. Collector data persists on disk.")
minutes = st.sidebar.slider("Rolling window (minutes)", 1, 60, 5)
limits = {}
with st.sidebar.expander("Rule thresholds"):
    st.caption("Session IP changes counts distinct IPs. Success after failures counts preceding failures.")
    for name, _, _, _, default, *_ in RULES:
        limits[name] = st.number_input(name, 2 if name == "Session IP changes" else 1, 100, default)


def load():
    if mode == "Live SQLite":
        return recent(), 0
    if mode == "Upload":
        if not upload:
            return None, 0
        streams = upload
        for stream in streams:
            stream.seek(0)
    else:
        streams = [ROOT / "sample.log"]
        if mode == "Mixed sample":
            streams.append(ROOT / "sample.jsonl")
    parts = [parse_log_file(s) for s in streams]
    return (pd.concat(parts, ignore_index=True).sort_values("timestamp", kind="stable"),
            sum(part.attrs["skipped"] for part in parts))


@st.fragment(run_every=3 if mode == "Live SQLite" else None)
def dashboard():
    df, skipped = load()
    if df is None:
        st.info("Select one or more log files in the sidebar.")
        return
    st.caption(f"{mode}  /  UTC  /  {len(df):,} events  /  " +
               ("See collector for rejected lines" if mode == "Live SQLite" else f"{skipped:,} lines skipped"))
    if df.empty:
        st.info("Waiting for collector.py to receive events." if mode == "Live SQLite"
                else "No valid records. Check the format and timezone.")
        return
    alerts = detect(df, minutes, limits)
    for col, label, value in zip(st.columns(4),
            ["Source IPs", "HTTP client errors", "HTTP server errors", "Findings"],
            [df.ip.nunique(), df.status.between(400, 499).sum(), (df.status >= 500).sum(), len(alerts)]):
        col.metric(label, int(value))

    st.subheader("Findings")
    st.caption("Strongest window per rule and entity. Score counts matches, distinct session IPs or "
               "failures preceding a successful sign-in. Priority guides review.")
    if alerts.empty:
        st.info("No threshold reached.")
    else:
        st.dataframe(alerts, hide_index=True, width="stretch")
        st.download_button("Export findings", alerts.assign(window_minutes=minutes).to_json(
            orient="records", date_format="iso"), "findings.json", "application/json")

    ip = st.selectbox("Investigate a source IP", ["All"] + sorted(df.ip.unique()))
    view = df if ip == "All" else df[df.ip == ip]
    case, timeline, profile = st.tabs(["Automatic investigation", "Event explorer", "Traffic profile"])
    with case:
        st.caption("All findings. Explorer filters apply only to the other two tabs.")
        if not alerts.empty:
            options = {f"{a.rule} / {a.entity}": a for a in alerts.itertuples()}
            alert = options[st.selectbox("Review finding", list(options))]
            related = context(df, alert, minutes)
            st.write(f"{alert.priority} priority · {alert.events} matching events · "
                     f"{alert.ips} IPs · {alert.sources}")
            st.info(alert.next_check)
            st.caption("Context includes the same entity and associated accounts or sessions "
                       "within one window before and after the finding. Related events may be benign.")
            st.dataframe(related, hide_index=True, width="stretch")
            st.download_button("Export context", related.to_json(orient="records", date_format="iso"),
                               "context.json", "application/json")
    with timeline:
        for col, field in zip(st.columns(4), ["source", "account", "session_id", "status"]):
            selected = col.multiselect(field, sorted(x for x in view[field].unique() if x))
            if selected:
                view = view[view[field].isin(selected)]
        st.dataframe(view, hide_index=True, width="stretch")
    with profile:
        st.write("Events by active minute (UTC)")
        if not view.empty:
            st.bar_chart(view.timestamp.dt.floor("min").value_counts().sort_index())
            for col, label, key in zip(st.columns(3), ["HTTP status", "Top paths", "Top IPs"],
                                       ["status", "url", "ip"]):
                col.write(label)
                col.dataframe(view.loc[view[key].astype(bool), key].value_counts().head(10).rename("Events"))


dashboard()

