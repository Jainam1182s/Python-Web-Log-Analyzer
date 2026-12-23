import json
from pathlib import Path

import pandas as pd
import streamlit as st

from analyzer import RULES, context, detect
from collector import LIMIT, recent
from parser import parse_log_file
from scenarios import CASES, generate
from shop import SHOP_DB, shop

ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title="Web Log Analyzer · SOC Lab", layout="wide")
st.html("<style>" + (ROOT / "soc.css").read_text(encoding="utf8") + "</style>")
identity, appearance = st.columns([3, 1.45], vertical_alignment="center")
brand = identity.empty()
theme = appearance.radio("Theme", ["Dark", "Light", "System"], horizontal=True, index=2,
                                     key="theme", label_visibility="collapsed") or "System"
mode = st.radio("Workspace", ["SOC simulation", "Live monitoring", "Historical replay", "Custom analysis"],
                horizontal=True, key="workspace", label_visibility="collapsed")
label = {"Live monitoring": "Operational · SQLite", "Custom analysis": "Operational · In memory"}.get(
    mode, "Demonstration")
mast = (ROOT / "mast.html").read_text(encoding="utf8").replace("MODE", label)
brand.html(mast.replace('class="mast"', f'class="mast soc-{theme.lower()}"'))
st.title({"SOC simulation": "Investigate security events", "Live monitoring": "Monitor shop requests",
          "Custom analysis": "Analyze an access log", "Historical replay": "Historical replay"}[mode])
origin = mode
if mode == "Historical replay":
    from historical import show_replay
    show_replay()
    st.stop()

if mode == "Live monitoring":
    source = st.radio("Feed", ["Local shop", "SQLite collector"], key="feed")
    origin = source
    if source == "Local shop":
        st.subheader("Field Notes · local shop")
        st.caption("Only this computer can reach the training site. Open a product or the retired item "
                   "and watch the newest requests below. The site stays on until stopped or Python exits.")
        if shop.url is None:
            if st.button("Start local shop", type="primary"):
                shop.start()
                st.rerun()
        else:
            st.link_button("Visit the shop", shop.url, type="primary")
            if st.button("Stop local shop"):
                shop.stop()
                st.rerun()
        st.caption("Only local shop requests are stored in data/storefront.sqlite3.")
    else:
        st.caption("External events from collector.py · data/triage.sqlite3")
    st.caption(f"Updates every 3 seconds · Latest {LIMIT:,} arrivals")
elif mode == "SOC simulation":
    case = st.selectbox("Exercise", ["Mixed sample", "Access sample", *CASES], key="exercise_choice")
    origin = "Synthetic / " + case
    st.caption("Replay synthetic events and check the evidence behind each finding. Which record confirms a successful sign-in?")
    if case in CASES:
        if st.button("Generate new run", type="primary") or st.session_state.get("last_case") != case:
            st.session_state.exercise = generate(case)
            st.session_state.last_case = case
        st.write(case)

else:
    upload = st.container().file_uploader("Access logs or JSON Lines", type=["log", "txt", "jsonl"],
                                      accept_multiple_files=True)
    st.caption("In memory only. Use sanitized files. Reports include identifiers and paths.")


limits = {}
with st.expander("Rule thresholds"):
    minutes = st.slider("Rolling window (minutes)", 1, 60, 5)
    st.caption("Session IP changes counts distinct IPs. Success after failures counts preceding failures.")
    for name, _, _, _, default, *_ in RULES:
        limits[name] = st.number_input(name, 2 if name == "Session IP changes" else 1, 100, default)


def load():
    if mode == "Live monitoring":
        return (recent(SHOP_DB) if source == "Local shop" else recent()), 0
    if mode == "Custom analysis":
        if not upload:
            return None, 0
        streams = upload
        for stream in streams:
            stream.seek(0)
    else:
        if case in CASES:
            return st.session_state.exercise, 0
        streams = [ROOT / "sample.log"]
        if case == "Mixed sample":
            streams.append(ROOT / "sample.jsonl")
    parts = [parse_log_file(s) for s in streams]
    return (pd.concat(parts, ignore_index=True).sort_values("timestamp", kind="stable"),
            sum(part.attrs["skipped"] for part in parts))


def activity(df):
    minutes = df.timestamp.dt.floor("min")
    bins = (df.status.between(400, 599).groupby(minutes)
            .agg(["size", "sum"]).tail(500))
    peak = bins["size"].max()
    bars = "".join(
        f'<i title="{stamp:%Y-%m-%d %H:%M} UTC · {n} events · {errors} HTTP errors" '
        f'style="height:{100*n/peak}%"><b style="height:{100*errors/n}%"></b></i>'
        for stamp, n, errors in bins.itertuples(name=None))
    st.html(f'<div class="scope"><div class="legend"><b>Events by active minute · UTC</b>'
            f'<span>Orange · HTTP 4xx + 5xx</span></div><div class="pulse">{bars}</div>'
            f'<div class="legend"><div>{bins.index[0]:%Y-%m-%d %H:%M}</div>'
            f'<div>Peak {peak} / min</div><div>{bins.index[-1]:%Y-%m-%d %H:%M}</div></div></div>')
    if minutes.nunique() > 500:
        st.caption("Chart shows the latest 500 active minutes. Metrics cover all loaded events.")


@st.fragment(run_every=3 if mode == "Live monitoring" else None)
def dashboard():
    df, skipped = load()
    if df is None:
        st.info("Select one or more log files above.")
        return
    st.caption(f"{origin}  /  UTC  /  {len(df):,} events  /  " +
               ("Persistent SQLite storage" if mode == "Live monitoring" else f"{skipped:,} lines skipped"))
    if df.empty:
        st.info("Waiting for events from the selected feed." if mode == "Live monitoring"
                else "No valid records. Check the format and timezone.")
        return
    alerts = detect(df, minutes, limits)
    for col, label, value in zip(st.columns(4),
            ["Source IPs", "HTTP client errors", "HTTP server errors", "Findings"],
            [df.ip.nunique(), df.status.between(400, 499).sum(), (df.status >= 500).sum(), len(alerts)]):
        col.metric(label, int(value))

    activity(df)
    if mode == "Live monitoring":
        st.caption("Newest observed requests and events (UTC)")
        st.dataframe(df.tail(8).iloc[::-1], hide_index=True, width="stretch")
    if mode == "SOC simulation":
        st.download_button("Download synthetic JSON Lines", df.to_json(
            orient="records", lines=True, date_format="iso"), "simulation.jsonl", "application/x-ndjson")
    left, right = st.columns([1, 2], border=True)
    with left:
        st.subheader("Findings")
        st.caption("Strongest window per rule and entity.")
        if alerts.empty:
            st.info("No threshold reached.")
        else:
            st.dataframe(alerts, column_order=["rule", "priority", "entity", "events"], hide_index=True, width="stretch")
            st.download_button("Export findings", alerts.assign(window_minutes=minutes).to_json(
                orient="records", date_format="iso"), "findings.json", "application/json")

    with right:
        st.subheader("Automatic investigation")
        if not alerts.empty:
            options = {f"{a.rule} / {a.entity}": a for a in alerts.itertuples()}
            alert = options[st.selectbox("Review finding", list(options))]
            related = context(df, alert, minutes)
            st.write(f"{alert.priority} priority · {alert.events} matching events · "
                     f"{alert.ips} IPs · {alert.sources}")
            st.markdown("**What to check next**")
            st.info(alert.next_check)
            st.markdown("**Evidence timeline**")
            st.caption("Context includes the same entity and associated accounts or sessions "
                       "within one window before and after the finding. Related events may be benign.")
            st.dataframe(related, hide_index=True, width="stretch")
            st.download_button("Export context", related.to_json(orient="records", date_format="iso"),
                               "context.json", "application/json")
            report = dict(source=origin, window_minutes=minutes, thresholds=limits,
                          finding=json.loads(alerts.loc[[alert.Index]].to_json(
                              orient="records", date_format="iso"))[0],
                          context=json.loads(related.to_json(orient="records", date_format="iso")))
            st.download_button("Download investigation report", json.dumps(report, indent=2),
                               "investigation.json", "application/json")
        else:
            st.caption("Review the Event explorer for requests below the configured thresholds.")
    ip = st.selectbox("Investigate a source IP", ["All"] + sorted(df.ip.unique()), key="ip_choice")
    view = df if ip == "All" else df[df.ip == ip]
    timeline, profile = st.tabs(["Event explorer", "Traffic profile"])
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
