import json
import hashlib
from collections import Counter
from triage import mask
from case_report import pdf
from pathlib import Path

import pandas as pd
import streamlit as st

from analyzer import RULES, context, detect, prepare_events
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
mode = st.radio("Workspace", ["SOC simulation", "Live monitoring", "Custom analysis"],
                horizontal=True, key="workspace", label_visibility="collapsed")
label = {"Live monitoring": "Operational · SQLite", "Custom analysis": "Operational · Local"}.get(
    mode, "Demonstration")
mast = (ROOT / "mast.html").read_text(encoding="utf8").replace("MODE", label)
brand.html(mast.replace('class="mast"', f'class="mast soc-{theme.lower()}"'))
st.title({"SOC simulation": "Investigate security events", "Live monitoring": "Monitor shop requests",
          "Custom analysis": "Analyze local logs"}[mode])
origin = mode
masked = False
dataset = ""
statuses = ["Unreviewed", "Open", "Investigating", "Escalated", "Resolved", "False positive"]
if mode == "Live monitoring":
    source = st.radio("Feed", ["Local shop", "SQLite collector"], key="feed")
    origin = source
    horizon = st.selectbox("Event time range", [0, 5, 15, 60],
                           format_func=lambda n: f"Last {n} minutes" if n else "All loaded events")
    masked = st.checkbox("Mask identifiers in views and exports", value=False)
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
    st.caption("Select a finding, check the matching events and export your review.")
    if case in CASES:
        if st.button("Generate new run", type="primary") or st.session_state.get("last_case") != case:
            st.session_state.exercise = generate(case)
            st.session_state.last_case = case
        st.write(case)

else:
    large_mode = st.radio("Input", ["Quick upload", "Large files"], horizontal=True,
                          key="input_mode") == "Large files"
    if not large_mode:
        upload = st.container().file_uploader("Access logs or JSON Lines", type=["log", "txt", "jsonl"],
                                          accept_multiple_files=True)
        st.caption("Streamlit sends files to the Python server. For browser-only processing use the static demo. "
                   "Use sanitized data only. Limit 2 MiB total, 10,000 lines and 8,192 bytes per line.")
        masked = st.checkbox("Mask IPs, accounts, sessions and paths before display and export", value=True)
        if upload:
            if len(upload) > 10 or sum(len(f.getbuffer()) for f in upload) > 2*1024*1024:
                st.error("Select up to 10 files, at most 2 MiB combined.")
                st.stop()
            count = 0
            digest = hashlib.sha256()
            for f in upload:
                raw = f.getvalue()
                digest.update(len(raw).to_bytes(8, "big"))
                digest.update(raw)
                count += raw.count(b"\n") + int(not raw.endswith(b"\n"))
                if count > 10000 or b"\x00" in raw or any(len(line)>8192 for line in raw.split(b"\n")):
                    st.error("Use plain text within the line limits.")
                    st.stop()
            dataset = digest.hexdigest()


limits = {}
with st.expander("Detection settings · 16 rules"):
    dedup = st.checkbox("Count identical events once", True, key="dedup")
    varied = st.checkbox("Require two distinct paths for repeated 404s", True, key="varied")
    st.caption("Identical normalized records can be genuine requests in the same millisecond. "
               "Disable these filters to review every repeat, including a single broken link.")
    minutes = st.slider("Rolling window (minutes)", 1, 60, 5)
    st.caption("Diversity rules count distinct paths, accounts or IPs. Success after failures counts preceding failures.")
    for name, _, _, _, default, *_ in RULES:
        limits[name] = st.number_input(name, 2 if name == "Session IP changes" else 1, 100, default)


if mode == "Custom analysis" and large_mode:
    from large_ui import workspace
    workspace(minutes, limits, dedup, varied, statuses)
    st.stop()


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
    as_of = pd.Timestamp.now(tz="UTC")
    if mode == "Live monitoring" and not df.empty:
        newest = df.timestamp.max()
        st.caption(f"Newest event {newest:%Y-%m-%d %H:%M:%S} UTC · Checked {as_of:%H:%M:%S} UTC")
        if newest > as_of:
            st.warning("Future timestamp detected. Check the source clock and time zone.")
        if horizon:
            df = df[df.timestamp.between(as_of - pd.Timedelta(minutes=horizon), as_of)]
            if df.empty:
                st.info("No events in this time range. Select All loaded events to inspect older records.")
                return
    st.caption(f"{origin}  /  UTC  /  {len(df):,} events  /  " +
               ("Persistent SQLite storage" if mode == "Live monitoring" else f"{skipped:,} lines skipped"))
    if df.empty:
        st.info("Waiting for events from the selected feed." if mode == "Live monitoring"
                else "No valid records. Check the format and timezone.")
        return
    df, repeats = prepare_events(df, dedup)
    removed = repeats if dedup else 0
    st.caption(f"{len(df):,} analyzed · {repeats:,} identical repeats · {removed:,} excluded · "
               f"404 path minimum {2 if varied else 1}")
    if masked:
        original = df
        df = mask(df)
        st.caption("Masked view · Aliases apply to this batch. Original inputs and stored logs are unchanged.")
    matches = {}
    alerts = detect(df, minutes, limits, matches=matches, varied_paths=varied)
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
    top = int(alerts.risk.max()) if not alerts.empty else 0
    high = int((alerts.priority == "High").sum())
    st.html(f'<div class="brief"><strong>Investigation queue</strong><span>{high} high priority</span>'
            f'<span>Peak risk {top} / 100</span><span>{minutes} min window</span></div>')
    st.caption("16 rules · Base 15 / 40 / 70 by priority. Add 5 per excess unit (up to 20) and 10 for multiple IPs.")
    st.caption("Risk estimates review priority, not probability. ATT&CK references are hypotheses. "
               "Case details stay in this session. Export before closing. Notes and owner are unmasked.")
    left, right = st.columns([1, 2], border=True)
    with left:
        st.subheader("Findings")
        st.caption("Strongest window per rule and entity.")
        if alerts.empty:
            st.info("No findings under current settings. Review the Event explorer and detection filters.")
        else:
            st.dataframe(alerts, column_order=["rule", "risk", "priority", "entity", "events"], hide_index=True, width="stretch")
            st.download_button("Export findings", alerts.assign(window_minutes=minutes).to_json(
                orient="records", date_format="iso"), "findings.json", "application/json")

    with right:
        st.subheader("Automatic investigation")
        if not alerts.empty:
            options = {f"{a.rule} / {a.entity}": a for a in alerts.itertuples()}
            alert = options[st.selectbox("Review finding", list(options))]
            related = context(df, alert, minutes).copy()
            triggers = matches[alert.rule, alert.entity]
            related.insert(0, "evidence", ["Match" if i in triggers else "Context" for i in related.index])
            st.write(f"{alert.priority} priority · {alert.events} matching events · "
                     f"{alert.ips} IPs · {alert.sources}")
            st.markdown(f"**Risk {alert.risk} / 100**")
            if alert.technique:
                code = alert.technique.replace(".", "/")
                st.markdown(f"[ATT&CK hypothesis · {alert.technique}](https://attack.mitre.org/techniques/{code}/)")
            st.markdown("**What to check next**")
            st.info(alert.next_check)
            st.markdown("**Evidence timeline**")
            st.caption("Context includes the same entity and associated accounts or sessions "
                       "within one window before and after the finding. Related events may be benign.")
            st.dataframe(related, hide_index=True, width="stretch")
            st.download_button("Export context", related.to_json(orient="records", date_format="iso"),
                               "context.json", "application/json")
            identity = alert.entity
            if masked:
                identity = original.loc[df[alert.group] == alert.entity, alert.group].iloc[0]
            case_id = hashlib.sha256(json.dumps([origin, dataset, masked, alert.rule, identity,
                                                alert.start.isoformat()]).encode()).hexdigest()
            cases = st.session_state.setdefault("reviews", {})
            saved = cases.get(case_id, {"status":"Unreviewed", "owner":"", "notes":""})
            st.markdown("**Incident review**")
            status = st.selectbox("Status", statuses, index=statuses.index(saved["status"]), key="s"+case_id)
            owner = st.text_input("Owner", value=saved["owner"], max_chars=48, key="o"+case_id)
            notes = st.text_area("Investigation notes", value=saved["notes"], max_chars=500, key="n"+case_id)
            incident = dict(status=status, owner=owner, notes=notes)
            if incident != saved:
                cases[case_id] = incident
            if cases:
                totals = Counter(c["status"] for c in cases.values())
                st.caption("Session reviews · " + " / ".join(f"{k} {v}" for k, v in totals.items()))
            report = dict(duplicate_count=repeats, excluded_duplicates=removed,
                          deduplicate=dedup, minimum_404_paths=2 if varied else 1,
                          generated_utc=as_of.isoformat(), events_analyzed=len(df),
                          range_minutes=(horizon or None) if mode=="Live monitoring" else None,
                          source=origin + (" (masked)" if masked else ""), incident=incident, window_minutes=minutes, thresholds=limits,
                          finding=json.loads(alerts.loc[[alert.Index]].to_json(
                              orient="records", date_format="iso"))[0],
                          context=json.loads(related.to_json(orient="records", date_format="iso")))
            st.caption("PDF summary uses ASCII and up to eight related events. JSON preserves full evidence.")
            st.download_button("Download PDF summary", pdf(report), "investigation.pdf", "application/pdf")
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
