"""Navigation and review centers scoped to the selected workspace."""
import json

import streamlit as st

from case_report import pdf
from incident import csv_bytes
from signals import volume_signal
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
    st.button(label, on_click=go, args=(page, area), width="stretch")


def sidebar():
    with st.sidebar:
        st.markdown(":material/verified_user: **SOC workspace**")
        area = st.selectbox("Workspace", ["Operational", "Demonstration"], key="area",
                            on_change=go, args=("Overview",))
        demo = area == "Demonstration"
        shortcuts = (["Overview", "SOC Simulation", "Live simulation", "Alerts", "Reports"] if demo else
                     ["Overview", "Live monitoring", "Log Analysis", "Alerts", "Reports", "Data sources", "Settings"])
        current = st.session_state.get("workspace", "Overview")
        for name in shortcuts:
            title = {"Overview":"Dashboard", "Alerts":"Incidents"}.get(name, name)
            active = current == name or (current == "Investigations" and name == "Alerts")
            st.button(title, key="link-"+name, on_click=go, args=(name,), width="stretch",
                      type="primary" if active else "secondary")
        with st.expander("Training Lab" if demo else "Administration"):
            pages = LAB if demo else OP
            page = st.radio("All tools", pages, key="workspace", label_visibility="collapsed")
        if not demo:
            st.caption("Open Settings for detection rules, notifications and privacy.")
        st.divider()
        st.caption("Training data only" if demo else "Private dashboard")
        if not demo:
            import os
            url = os.getenv("WLA_CONSOLE_URL","")
            if url.startswith(("https://","http://127.0.0.1:")):
                st.link_button("Operations Console",url)
            else:
                st.link_button("Set up web log monitoring","https://github.com/Jainam1182s/Python-Web-Log-Analyzer/blob/main/docs/TEAM.md")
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
        ("add_link", "Connect an authorized web log or check website availability."),
        ("description", "Scan existing logs from this computer."),
        ("monitor_heart", "Check new activity on a connected feed.")
    ])
    with st.container(key="quick"):
        for col, (label, target), (icon, hint) in zip(st.columns(3), actions, hints):
            with col:
                st.button(label, icon=f":material/{icon}:", on_click=go, args=(target,), width="stretch")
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
        with st.container(key="intro"):
            st.html('<div class="radar" aria-hidden="true"></div>')
            st.subheader("Suggested exercise" if demo else "Waiting for your first analysis")
            st.write("Open Live simulation to trace repeated MFA prompts, a role change and a bulk export." if demo else
                     "Your event timeline and findings will appear here after you open a feed or scan a file.")
            if demo:
                action("Open live simulation", "Live simulation")
            else:
                with st.expander("Help me choose a source"):
                    goal=st.radio("What do you have?", ["A saved log file","A growing log on this computer",
                                  "A website I manage","An existing collector"], key="first-source")
                    route,hint={
                        "A saved log file":(None,"Choose an authorized access log or JSON Lines file. Review skipped lines before trusting totals."),
                        "A growing log on this computer":("Private agent","Select the file once and run the private agent. It watches new lines while running."),
                        "A website I manage":("Website","Verify your domain and authorize a feed. A URL alone only shows availability."),
                        "An existing collector":("Log Collector","Pipe normalized events into the collector and check the latest arrival.")
                    }[goal]
                    st.write(hint)
                    def begin():
                        if route:
                            section["source"]=route
                        go("Data sources" if route else "Log Analysis")
                    st.button("Continue setup",on_click=begin)
                action("Explore with training data", "Overview", "Demonstration")
        return
    st.subheader("Latest analysis")
    st.caption(snap["caption"])
    alerts = snap["alerts"]
    for col, name, value in zip(st.columns(4), ["Events", "Findings", "High priority", "Source IPs"],
                                [snap["count"], len(alerts), (alerts.priority=="High").sum(), snap["ips"]]):
        col.metric(name, f"{value:,}")
    st.bar_chart(snap["timeline"], color="#9071e8" if demo else "#14b8a6", height=190)
    signal = volume_signal(snap["timeline"])
    if signal:
        headline = "Elevated event volume" if signal["unusual"] else "Event volume within baseline"
        with st.container(border=True):
            st.markdown("**" + headline + "**")
            st.write(f'{signal["observed"]:,} events in the last observed minute · '
                     f'Median {signal["baseline"]:g} across {signal["minutes"]} earlier active minutes')
            st.caption(f'Flag above {signal["threshold"]:g} events. Use the largest of 20, three times the median '
                       f'or the median plus six median absolute deviations (MAD {signal["mad"]:g}). '
                       'The last minute may be incomplete. This is context only.')
    else:
        st.caption("Volume comparison needs six active minutes in this analysis.")
    if st.toggle("Executive summary", key="summary-"+str(demo)):
        urgent = alerts[alerts.priority.isin(["High", "Critical"])]
        if alerts.empty:
            st.info("No findings in the loaded data. Check the source and time range before drawing conclusions.")
        else:
            lead = alerts.sort_values("risk", ascending=False).iloc[0]
            st.write(f"{len(urgent)} findings need priority review. The highest risk finding is {lead.rule}.")
            st.write("Recommended action", lead.next_check)
            action("Open investigation queue", "Alerts")
        return
    st.dataframe(alerts[["priority","rule","events","end"]].head(8), hide_index=True, width="stretch")
    action("Review alerts", "Alerts")


def center(page, section, demo):
    if page == "Overview":
        overview(demo, section)
    elif page == "Guided tour":
        st.write("1. Run the identity exercise and watch the events arrive.")
        st.write("2. Open Investigations and look for repeated MFA prompts. Compare the role change and export times.")
        st.write("3. Select Investigate, record your decision and save the review. Download a PDF in Reports.")
        action("Start identity exercise", "Live simulation")
    elif page == "Alerts":
        snap = section.get("scan")
        if snap is None:
            st.info("No incidents to review yet. Start an analysis to populate this queue.")
            action("Start an exercise" if demo else "Analyze a log", "SOC Simulation" if demo else "Log Analysis")
            return
        st.caption(snap["caption"])
        queue = snap["alerts"]
        if queue.empty:
            st.info("No findings in this analysis. Check the time window and enabled rules before closing your review.")
            return
        left, right = st.columns([2, 3])
        level = left.multiselect("Priority", ["High", "Medium", "Low"])
        search = right.text_input("Search rule or entity", placeholder="Rule, account, IP or path").strip()
        alerts = queue[queue.priority.isin(level)] if level else queue
        if search:
            text = alerts.rule + " " + alerts.entity.astype(str)
            alerts = alerts[text.str.contains(search, case=False, regex=False)]
        if alerts.empty:
            st.info("No matching findings. Clear the search or change the priority filter.")
            return
        counts = alerts.priority.value_counts()
        st.caption(f"Showing {len(alerts):,} of {len(queue):,} findings   ·   " +
                   "   ·   ".join(f"{counts.get(p, 0):,} {p.lower()}" for p in ("High", "Medium", "Low")))
        full = st.checkbox("Show all finding details")
        columns = ["priority", "risk", "rule", "entity", "events", "end"]
        st.dataframe(alerts if full else alerts[columns], hide_index=True, width="stretch",
                     column_config={
                         "priority": "Priority", "rule": "Rule", "entity": "Entity",
                         "risk": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%d"),
                         "events": "Events", "end": "Last event (UTC)"})
        with st.container(border=True):
            choice = st.selectbox("Open evidence", list(alerts.index),
                                  format_func=lambda i: snap["labels"][i])
            selected = alerts.loc[choice]
            st.caption(f"{selected.priority} priority · Risk {selected.risk}/100 · {selected.events} matching events")
            st.write(selected.next_check)
            st.button("Investigate", type="primary", on_click=investigate, args=(section, choice))
    elif page == "Reports":
        reports = section.get("reports", {})
        if not reports:
            st.info("No reports prepared yet. Open a finding to prepare a report. Large scans also offer exports in their review screen.")
            action("Review incidents","Alerts")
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
        st.markdown("[Trust Center · consent, retention, deletion and credentials](https://github.com/Jainam1182s/Python-Web-Log-Analyzer/blob/main/docs/PRIVACY.md)")
        action("Manage connections", "Data sources")
    elif page == "Settings":
        st.write("Open ◐ in the header to select a theme. Times are shown in UTC.")
        if not demo:
            st.subheader("Workspace settings")
            for col,(label,target) in zip(st.columns(3),[("Detection rules","Detection rules"),
                         ("Source connections","Data sources"),("Privacy and sharing","Privacy")]):
                with col:
                    action(label,target)
            st.caption("Team accounts, journal backups and source health are managed in the Operations Console.")
            options = ["Off", "High only", "High and medium"]
            preference = st.selectbox("In-app notifications", options,
                                      index=options.index(section.get("notify", "Off")))
            if preference != section.get("notify"):
                section.pop("seen_alerts", None)
                section["notify"] = preference
            st.caption("Session only. Shows new findings during live monitoring and in-memory analysis. "
                       "The first scan includes existing matches. No external messages are sent.")
            st.write("Storage · "+storage.backend())
            st.markdown("[Storage and deployment guide](https://github.com/Jainam1182s/Python-Web-Log-Analyzer/blob/main/docs/OPERATIONS.md)")
        if st.button("Clear this workspace’s session snapshots and report list"):
            for k in ("scan","reports","choice","seen_alerts"):
                section.pop(k,None)
            st.success("Session snapshots cleared. Saved files and reviews remain.")


def investigate(section, choice):
    section["choice"] = choice
    go("Investigations")
