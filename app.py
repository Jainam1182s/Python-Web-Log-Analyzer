import json
import hashlib
from collections import Counter
from triage import mask
import storage
import site_ui
import navigation as nav
import time
from incident import linked, tools
from behavior import POLICY
from response_policy import targets, DEFAULT_TARGETS
from ops_rules import account_chains
from pathlib import Path

import pandas as pd
import streamlit as st
from signals import new_alerts

from analyzer import RULES, context, detect, prepare_events
from collector import LIMIT, recent
from large_ui import EXERCISES, intake, workspace
from parser import parse_log_file
from scenarios import CASES, generate, identity_case
from shop import SHOP_DB, shop

ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title="Web Log Analyzer", layout="wide")
import os
if "WLA_USERS" in os.environ:
    from ops_api import principal
    if not st.session_state.get("operator"):
        with st.form("local-login"):
            secret = st.text_input("Local administrator access key", type="password")
            if st.form_submit_button("Sign in"):
                user = principal(secret)
                if user and user[0]=="admin":
                    st.session_state.operator = user[1]
                    st.rerun()
                st.error("Administrator key required")
        st.stop()
    if st.sidebar.button("Sign out"):
        st.session_state.clear()
        st.rerun()
if site_ui.private():
    site_ui.connections.restore()
st.html("<style>" + (ROOT / "web/shared/soc.css").read_text(encoding="utf8") + "</style>")
identity, appearance = st.columns([5, 1], vertical_alignment="center")
brand = identity.empty()
with appearance.popover("◐", help="Appearance"):
    theme = st.radio("Theme", ["Dark", "Light", "System"], index=2, key="theme")
if "next_page" in st.session_state:
    st.session_state.workspace = st.session_state.pop("next_page")
demo, page = nav.sidebar()
label = "Demonstration" if demo else "Operational"
section = st.session_state.setdefault("desk-"+label, {})
mode = {"Training shop":"Live monitoring", "Live simulation":"SOC Simulation",
        "Large log lab":"SOC Simulation", "Data sources":"Live monitoring"}.get(page,page)
mast = (ROOT / "web/shared/mast.html").read_text(encoding="utf8").replace("<em>MODE</em>", "")
accent = "training" if demo else "operations"
brand.html(mast.replace('class="mast"', f'class="mast {accent} soc-{theme.lower()}"'))
if demo:
    st.caption("Simulated data")
st.title({"Overview":"Training overview" if demo else "Security overview","Alerts":"Incidents"}.get(page,page))
if page in {"Overview","Guided tour","Alerts","Reports","Privacy","Privacy demo","Settings"}:
    nav.center(page, section, demo)
    st.stop()
if page == "Investigations" and "scan" not in section:
    st.info("Open an analysis or feed first. Large scans include their own evidence viewer.")
    st.stop()
origin = mode
masked = False
dataset = ""
exercise_size = 0
horizon = 0
statuses = ["Unreviewed", "Open", "Investigating", "Escalated", "Resolved", "False positive"]
if mode == "Live monitoring":
    if demo:
        source = "Local shop"
    else:
        sources = ["Website","Private agent","Log Collector"]
        if page == "Data sources":
            st.caption("Add or manage an authorized source. Private agent keeps detection on this computer.")
        source = st.selectbox("Data source", sources, index=sources.index(section.get("source","Website")))
        section["source"] = source
    origin = source
    if page != "Data sources":
        horizon = st.selectbox("Event time range", [0, 5, 15, 60],
                           format_func=lambda n: f"Last {n} minutes" if n else "All loaded events")
        masked = st.checkbox("Mask identifiers in views and exports", value=True, key=label+"-mask")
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
    elif source == "Private agent":
        if not site_ui.private():
            st.stop()
        import private_agent
        st.caption("Local detection · Sharing is off by default. Keep the agent running independently.")
        with st.expander("Set up or change privacy settings"):
            st.write("In your project terminal, select a log you are authorized to read. Only new lines are monitored.")
            st.code('python private_agent.py setup\npython private_agent.py run')
            st.write("Use preview to see the exact summary. Pairing is optional and requires a configured team portal.")
            st.code("python private_agent.py preview\npython private_agent.py pair\npython private_agent.py unpair")
            st.caption("On Windows you can use .\\PrivateAgent.ps1 Start after setup instead of leaving a terminal open.")
            st.caption("The private feed holds up to 10,000 events for 24 hours. Reports you save are separate.")
    elif source == "Website":
        if page == "Data sources":
            website = site_ui.select_site()
            section["website"] = website
        else:
            names = sorted(site_ui.monitor.SITES)
            if not names:
                st.info("No website connected. Choose another source or connect a website.")
                nav.action("Connect website", "Data sources")
                st.stop()
            preferred = section.get("website")
            website = st.selectbox("Connected website",names, index=names.index(preferred) if preferred in names else 0)
            section["website"] = website
        origin = "Website / " + website
    else:
        st.caption("Authorized event stream · "+storage.backend())
        if page=="Data sources":
            st.write("Pipe newline-delimited records into the collector from a terminal on this computer.")
            st.code('Get-Content -LiteralPath "C:\\logs\\access.log" -Tail 0 -Wait | python collector.py')
            st.markdown("[Collector setup](https://github.com/Jainam1182s/Python-Web-Log-Analyzer#readme)")
    if page == "Data sources":
        nav.action("Open live monitoring", "Live monitoring")
        st.stop()
    st.caption(f"Updates every 3 seconds · Latest {LIMIT:,} arrivals")
elif mode == "SOC Simulation":
    choices = list(EXERCISES) if page=="Large log lab" else ["Mixed sample","Access sample","Identity to export",*CASES]
    if page=="Live simulation":
        case = "Identity to export"
        if st.button("Replay seven events") or "start" not in section:
            section["start"] = time.monotonic()
    else:
        case = st.selectbox("Exercise", choices, key="exercise_choice")
    exercise_size = EXERCISES.get(case, 0)
    origin = "Synthetic / " + case
    st.caption("Select a finding, check the matching events and export your review.")
    if case in CASES:
        if st.button("Generate new run", type="primary") or st.session_state.get("last_case") != case:
            st.session_state.exercise = generate(case)
            st.session_state.last_case = case
        st.write(case)

elif mode == "Log Analysis":
    upload, local_files = intake()
    with st.expander("Cloud audit logs"):
        st.write("Select a JSONL file with one AWS CloudTrail, Google Cloud Audit or Azure Activity record per line. "
                 "Only supported records with a client IP and actor are processed. Review skipped counts.")
        st.code('python cloud_events.py ../export.json ../converted.jsonl')
        st.caption("Optional conversion for small JSON exports up to 16 MiB. Store both files privately.")


limits = {}
prefs = section.get("rules", {})
if page!="Investigations":
    with st.expander("Detection settings · 40 rules", expanded=page=="Detection rules"):
        st.caption(f"Storage · {storage.backend()} · Log history and saved reviews")
        st.caption("16 adjustable rules and 24 behavior checks. Edit behavior.yaml to tune the latter.")
        st.table([dict(Check=v[0], Minimum=v[1], Priority=v[2]) for v in POLICY.values()])
        dedup = st.checkbox("Count identical events once", prefs.get("dedup", True), key=label+"dedup")
        varied = st.checkbox("Require two distinct paths for repeated 404s", prefs.get("varied", True), key=label+"varied")
        st.caption("Identical normalized records can be genuine requests in the same millisecond. "
                   "Disable these filters to review every repeat, including a single broken link.")
        minutes = st.slider("Rolling window (minutes)", 1, 60, prefs.get("minutes", 5), key=label+"mins")
        st.caption("Diversity rules count distinct paths, accounts or IPs. Success after failures counts preceding failures.")
        for name, _, _, _, default, *_ in RULES:
            limits[name] = st.number_input(name, 2 if name == "Session IP changes" else 1, 100,
                                           prefs.get("thresholds", {}).get(name, default), key=label+name)


    settings = dict(minutes=minutes, thresholds=limits, dedup=dedup, varied=varied)
    section["rules"] = settings
    if page=="Detection rules":
        st.button("Restore default thresholds", on_click=nav.reset, args=(section,label))
        st.caption("Settings apply to dashboard analyses in this workspace for this session. Background agents use defaults.")
        st.stop()
if exercise_size:
    workspace(settings, statuses, count=exercise_size)
if mode == "Log Analysis":
    dataset = workspace(settings, statuses, upload, local_files)
    masked = st.checkbox("Mask identifiers in tables and reports", True)


def load():
    if mode == "Live monitoring":
        if source == "Private agent":
            return private_agent.display(), 0
        if source == "Website":
            return site_ui.live(website), 0
        return (recent(SHOP_DB) if source == "Local shop" else recent()), 0
    if mode == "Log Analysis":
        streams = upload
        for stream in streams:
            stream.seek(0)
    else:
        if case=="Identity to export":
            rows = identity_case()
            if page=="Live simulation":
                rows = rows.head(1+int(time.monotonic()-section["start"]))
            return rows,0
        if case in CASES:
            return st.session_state.exercise, 0
        streams = [ROOT / "samples/sample.log"]
        if case == "Mixed sample":
            streams.append(ROOT / "samples/sample.jsonl")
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


def analyze():
    df, skipped = load()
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
               ("Persistent storage" if mode == "Live monitoring" else f"{skipped:,} lines skipped"))
    if df.empty:
        st.info("No events received yet. Check the selected source, collector and last arrival time." if mode == "Live monitoring"
                else "No valid records. Check the format and timezone.")
        return
    df, repeats = prepare_events(df, dedup)
    removed = repeats if dedup else 0
    st.caption(f"{len(df):,} analyzed · {repeats:,} identical repeats · {removed:,} excluded · "
               f"404 path minimum {2 if varied else 1}")
    matches = {}
    preview = st.empty()
    if len(df)>=1000 and "scan" not in section:
        preview.html('<div class="scanPreview" role="status" aria-label="Analyzing events">' +
                     '<i></i>'*5 + '</div>')
    try:
        alerts = detect(df, minutes, limits, matches=matches, varied_paths=varied)
    finally:
        preview.empty()
    if masked:
        original = df
        df = mask(df)
        st.caption("Masked view · Aliases apply to this batch. Original inputs and stored logs are unchanged.")
        raw_matches, matches = matches, {}
        for i, a in alerts.iterrows():
            visible = df.loc[original[a.group]==a.entity,a.group].iloc[0]
            matches[a.rule,visible] = raw_matches[a.rule,a.entity]
            alerts.at[i,"entity"] = visible
    for col, label, value in zip(st.columns(4),
            ["Source IPs", "HTTP client errors", "HTTP server errors", "Findings"],
            [df.ip.nunique(), df.status.between(400, 499).sum(), (df.status >= 500).sum(), len(alerts)]):
        col.metric(label, int(value))

    activity(df)
    if mode == "Live monitoring":
        st.caption("Newest observed requests and events (UTC)")
        st.dataframe(df.tail(8).iloc[::-1], hide_index=True, width="stretch")
    if mode == "SOC Simulation":
        st.download_button("Download synthetic JSON Lines", df.to_json(
            orient="records", lines=True, date_format="iso"), "simulation.jsonl", "application/x-ndjson")
    ids = {}
    for alert in alerts.itertuples():
        identity = original.loc[df[alert.group]==alert.entity,alert.group].iloc[0] if masked else alert.entity
        ids[alert.Index] = hashlib.sha256(json.dumps([origin,dataset,masked,alert.rule,identity,
                                                     alert.start.isoformat()]).encode()).hexdigest()
    snap = section["scan"] = dict(alerts=alerts, count=len(df), ips=df.ip.nunique(), ids=ids,
        labels=[f"{a.rule} / {a.entity}" for a in alerts.itertuples()],
        caption=f"{origin} · {as_of:%Y-%m-%d %H:%M:%S} UTC",
        timeline=df.timestamp.dt.floor("min").value_counts().sort_index().tail(500),
        details=(df,alerts,matches,origin,dataset,masked,as_of,repeats,removed,horizon,mode,settings))
    if not demo:
        count = new_alerts(section, snap)
        if count:
            st.toast(f"{count} new findings in Alerts", icon=":material/notifications:")
    section.pop("choice",None)
    return snap


def review(snap):
    df,alerts,matches,origin,dataset,masked,as_of,repeats,removed,horizon,mode,options = snap["details"]
    minutes, limits, dedup, varied = (options[x] for x in ("minutes","thresholds","dedup","varied"))
    st.caption(snap["caption"])
    review_limits = DEFAULT_TARGETS if demo else targets()
    if "cloud" in df.source.values or "api" in df.source.values:
        chain = next(account_chains(df, {"thresholds": limits, "disabled": []}), None)
        if chain:
            st.warning(f"Critical correlation · {chain['entity']} · {chain['reason']} "
                       f"Review within {review_limits['Critical']} minutes. "
                       "This Operations Console preview is separate from the 40 checks.")
    top = int(alerts.risk.max()) if not alerts.empty else 0
    high = int((alerts.priority == "High").sum())
    st.html(f'<div class="brief"><strong>Investigation queue</strong><span>{high} high priority</span>'
            f'<span>Peak risk {top} / 100</span><span>{minutes} min window</span></div>')
    st.caption("40 checks · Risk ranks triage priority. Behavior baselines use earlier events in this analysis.")
    st.caption("Risk estimates review priority, not probability. ATT&CK references are hypotheses. "
               "Save reviews under Incident timeline to retain them. Notes and owner are unmasked.")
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
            alert = options[st.selectbox("Review finding", list(options), index=section.get("choice",0))]
            related = context(df, alert, minutes).copy()
            triggers = matches[alert.rule, alert.entity]
            related = df.loc[sorted(set(related.index) | triggers)].copy()
            related.insert(0, "evidence", ["Match" if i in triggers else "Context" for i in related.index])
            st.write(f"{alert.priority} priority · {alert.events} matching events · "
                     f"{alert.ips} IPs · {alert.sources}")
            st.markdown(f"**Risk {alert.risk} / 100**")
            st.caption(f"{alert.confidence} · {alert.reason} · Review target {review_limits[alert.priority]} min")
            if alert.critical:
                st.warning("Critical asset involved")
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
            case_id = snap["ids"][alert.Index]
            cases = section.setdefault("reviews", {})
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
                          review_target_minutes=review_limits[alert.priority],
                          finding=json.loads(alerts.loc[[alert.Index]].to_json(
                              orient="records", date_format="iso"))[0],
                          context=json.loads(related.to_json(orient="records", date_format="iso")))
            st.caption("PDF summary uses ASCII and up to eight related events. JSON preserves full evidence.")
            timeline = linked(report["finding"],json.loads(alerts.to_json(orient="records",date_format="iso")))
            tools(report,timeline,case_id)
        else:
            st.caption("Review the Event explorer for requests below the configured thresholds.")
    explore(df)


def explore(df):
    ip = st.selectbox("Investigate a source IP", ["All"] + sorted(df.ip.unique()), key="ip_choice" if demo else "operational_ip")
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
        else:
            st.info("No events match these filters. Clear the event search or widen the time range.")


@st.fragment(run_every=3 if mode == "Live monitoring" else 1 if page=="Live simulation" else None)
def dashboard():
    if page == "Investigations":
        review(section["scan"])
        return
    snap = analyze()
    if snap is None:
        return
    if demo or mode == "Log Analysis":
        review(snap)
        return
    alerts = snap["alerts"]
    if not alerts.empty:
        st.subheader("Recent findings")
        st.dataframe(alerts[["priority","rule","entity","events","end"]].head(8), hide_index=True, width="stretch")
        if st.button("Open alert queue"):
            st.session_state.next_page = "Alerts"
            st.rerun()
    explore(snap["details"][0])


dashboard()
