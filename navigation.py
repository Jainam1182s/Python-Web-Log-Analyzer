"""Navigation and review centers scoped to the selected workspace."""
import json

import streamlit as st

from case_report import pdf
from incident import csv_bytes
import monitor
import storage

OP = ["Overview", "Live monitoring", "Log Analysis", "Alerts", "Investigations",
      "Reports", "Data sources", "Detection rules", "Privacy", "Settings"]
LAB = ["Overview", "Guided tour", "SOC Simulation", "Live simulation", "Training shop",
       "Large log lab", "Alerts", "Investigations", "Reports", "Privacy demo", "Settings"]


def go(page, area=None):
    if area:
        st.session_state.area = area
    st.session_state.workspace = page


def reset(section, label):
    rules = section.pop("rules", {})
    for key in ("dedup", "varied", "mins", *rules.get("thresholds", {})):
        st.session_state.pop(label+key, None)


def action(label, page, area=None):
    st.button(label, on_click=go, args=(page, area), use_container_width=True)


def sidebar():
    with st.sidebar:
        st.markdown("**Web Log Analyzer**")
        area = st.selectbox("Workspace", ["Operational", "Demonstration"], key="area",
                            on_change=go, args=("Overview",))
        demo = area == "Demonstration"
        page = st.radio("Navigation", LAB if demo else OP, key="workspace", label_visibility="collapsed")
        st.divider()
        st.caption("Training data only" if demo else "Private dashboard")
        st.link_button("Help and documentation", "https://github.com/Jainam1182s/Python-Web-Log-Analyzer")
    return demo, page


def overview(demo, section):
    if demo:
        st.caption("Training workspace · Exercises and reviews stay separate from operational monitoring.")
        actions = [("Start guided tour", "Guided tour"), ("Run an exercise", "SOC Simulation"),
                   ("Try live simulation", "Live simulation")]
    else:
        with monitor.LOCK:
            hosts = sorted(monitor.SITES)
        st.caption("Private workspace · "+str(len(hosts))+" configured websites")
        actions = [("Connect a source", "Data sources"), ("Analyze a file", "Log Analysis"),
                   ("View live events", "Live monitoring")]
    hints = ([
        ("map", "See the steps from detection to a report."),
        ("science", "Investigate a set of synthetic events."),
        ("play_circle", "Watch seven events arrive in sequence.")
    ] if demo else [
        ("add_link", "Set up a website, private agent or collector."),
        ("description", "Scan existing logs from this computer."),
        ("monitor_heart", "Check new activity on a connected feed.")
    ])
    with st.container(key="quick"):
        for col, (label, target), (icon, hint) in zip(st.columns(3), actions, hints):
            with col:
                st.button(label, icon=f":material/{icon}:", on_click=go, args=(target,), use_container_width=True)
                st.caption(hint)
    if not demo and hosts:
        st.subheader("Website health")
        for host in hosts:
            site = monitor.SITES.get(host)
            if site:
                with site.lock:
                    state = site.samples[0]["state"] if site.samples else "Checking"
                st.text(f"{host} · {state}")
    snap = section.get("scan")
    if not snap:
        with st.container(border=True):
            st.subheader("Suggested exercise" if demo else "Waiting for your first analysis")
            st.write("Open Live simulation to trace repeated MFA prompts, a role change and a bulk export." if demo else
                     "Your event timeline and findings will appear here after you open a feed or scan a file.")
            if not demo:
                action("Explore with training data", "Overview", "Demonstration")
        return
    st.subheader("Latest analysis")
    st.caption(snap["caption"])
    alerts = snap["alerts"]
    for col, name, value in zip(st.columns(4), ["Events", "Findings", "High priority", "Source IPs"],
                                [snap["count"], len(alerts), (alerts.priority=="High").sum(), snap["ips"]]):
        col.metric(name, f"{value:,}")
    st.bar_chart(snap["timeline"], color="#9071e8" if demo else "#14b8a6", height=190)
    st.dataframe(alerts[["priority","rule","events","end"]].head(8), hide_index=True, width="stretch")
    action("Review alerts", "Alerts")


def center(page, section, demo):
    if page == "Overview":
        overview(demo, section)
    elif page == "Guided tour":
        st.write("1. Run the identity exercise and watch the events arrive.")
        st.write("2. Open Alerts and look for repeated MFA prompts. Compare the role change and export times.")
        st.write("3. Open Investigations, record your decision and save the review. Download a PDF in Reports.")
        action("Start identity exercise", "Live simulation")
    elif page == "Alerts":
        snap = section.get("scan")
        if snap is None:
            st.info("Open a feed or run an analysis first.")
            return
        st.caption(snap["caption"])
        alerts = snap["alerts"]
        level = st.multiselect("Priority", ["High","Medium","Low"])
        search = st.text_input("Search rule or entity")
        if level:
            alerts = alerts[alerts.priority.isin(level)]
        if search:
            alerts = alerts[(alerts.rule+" "+alerts.entity.astype(str)).str.contains(search, case=False, regex=False)]
        st.dataframe(alerts, hide_index=True, width="stretch")
        if not alerts.empty:
            choice = st.selectbox("Open evidence", list(alerts.index),
                                  format_func=lambda i: snap["labels"][i])
            st.button("Investigate", on_click=investigate, args=(section,choice))
    elif page == "Reports":
        reports = section.get("reports", {})
        if not reports:
            st.info("Open a finding to prepare a report. Large scans also offer exports in their review screen.")
            return
        st.caption("Recent reports prepared in this session · Last 20 opened findings")
        key = st.selectbox("Report", list(reversed(reports)), format_func=lambda k:
            reports[k]["source"]+" · "+reports[k]["finding"]["rule"]+" · "+reports[k]["generated_utc"][:19])
        r = reports[key]
        st.write(r["executive_summary"])
        st.download_button("PDF summary",pdf(r),"investigation.pdf","application/pdf")
        st.download_button("JSON investigation",json.dumps(r,indent=2),"investigation.json","application/json")
        st.download_button("CSV evidence",csv_bytes(r["context"]),"evidence.csv","text/csv")
    elif page == "Privacy demo":
        st.write("Preview what a paired private agent could share. This simulation sends nothing.")
        sample = {"high":3,"medium":0,"low":0,"categories":[21,38,40] if st.checkbox("Include rule numbers") else []}
        st.json(sample)
        if st.button("Simulate consent"):
            section["copy"] = sample
        if st.button("Revoke and delete"):
            section.pop("copy",None)
        st.caption("Simulated team copy" if "copy" in section else "Sharing off")
        if "copy" in section:
            st.json(section["copy"])
    elif page == "Privacy":
        st.write("Private agent sharing is opt-in. Website forwarding sends normalized events to a trusted receiver.")
        st.code("python private_agent.py preview\npython private_agent.py unpair")
        st.markdown("[Trust Center · consent, retention, deletion and credentials](https://github.com/Jainam1182s/Python-Web-Log-Analyzer/blob/main/PRIVACY.md)")
        action("Manage connections", "Data sources")
    elif page == "Settings":
        st.write("Choose Dark, Light or System in the header. Times are shown in UTC.")
        if not demo:
            st.write("Storage · "+storage.backend())
            st.markdown("[Storage and deployment guide](https://github.com/Jainam1182s/Python-Web-Log-Analyzer/blob/main/OPERATIONS.md)")
        if st.button("Clear this workspace’s session snapshots and report list"):
            for k in ("scan","reports","choice"):
                section.pop(k,None)
            st.success("Session snapshots cleared. Saved files and reviews remain.")


def investigate(section, choice):
    section["choice"] = choice
    go("Investigations")
