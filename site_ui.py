"""Guided setup for a single trusted operator."""
import http.client
import os
import secrets
import subprocess

import streamlit as st

import backend
import connections
import large_ui
import monitor


def private():
    return st.get_option("server.address") in {"127.0.0.1", "::1"} or os.getenv("SOC_COMPOSE_LOCAL") == "1"


def wizard():
    state = st.session_state
    if "challenge" not in state:
        st.write("**1 of 3 · Your website**")
        url = st.text_input("HTTPS homepage", placeholder="https://your-domain.example")
        st.caption("Use a site you administer. You’ll need access to its public files and private logs.")
        if st.button("Continue", type="primary"):
            try:
                host = monitor.domain(url)
                if host in monitor.SITES:
                    raise ValueError("Already connected. Select the website below.")
                state.challenge = host, secrets.token_urlsafe(32)
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))
        return

    host, token = state.challenge
    ready = state.get("verified_host") == host
    st.write(f"**{'3 of 3 · Connect logs' if ready else '2 of 3 · Verify ownership'}** · {host}")
    if not ready:
        st.write("Publish this text file at the address below and leave it there for automatic checks.")
        st.download_button("Download verification file", token, "web-log-analyzer.txt", "text/plain")
        st.code("https://"+host+monitor.PROOF)
        with st.expander("Or copy the file contents"):
            st.code(token)
        if st.button("Verify website", type="primary"):
            try:
                if not monitor.verified(host, token):
                    raise ValueError()
                state.verified_host = host
                st.rerun()
            except (ValueError, OSError, http.client.HTTPException):
                st.error("Check the exact file contents, public IPv4 address and HTTPS certificate. Redirects are unsupported.")
    else:
        local = large_ui.desktop_enabled() and st.radio(
            "Where are your logs?", ["On this computer", "On another server"]) == "On this computer"
        if local:
            st.write("Select one authorized .log, .txt or .jsonl file. Monitoring starts at the end and follows new lines.")
        else:
            st.write("Private receiver only. This forwards event records including identifiers. Use Private agent for summary sharing. Start the receiver, then run the log agent on the machine that has the logs. "
                     "Remote servers need a private HTTPS connection. See docs/OPERATIONS.md.")
        if st.button("Choose file and start monitoring" if local else "Start receiver and create key", type="primary"):
            try:
                paths = large_ui.choose_local() if local else (None,)
                if len(paths) != 1:
                    raise ValueError("Select one log file to continue.")
                key = connections.connect(host, token, paths[0])
                if key:
                    state.key_once = host, key
                state.website = host
                del state.challenge, state.verified_host
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))
            except (OSError, http.client.HTTPException, subprocess.SubprocessError):
                st.error("Check HTTPS verification, file access and receiver port 8765.")
    if st.button("Start over"):
        state.pop("verified_host", None)
        del state.challenge
        st.rerun()


def select_site():
    if not private():
        st.warning("Start the private dashboard on 127.0.0.1 for website monitoring.")
        st.stop()
    if connections.errors:
        st.warning("Some connections could not restart. Check data/connections and port 8765, then restart.")
    with st.expander("Connect Website", expanded=not monitor.SITES or "challenge" in st.session_state):
        wizard()
    if "key_once" in st.session_state:
        name, key = st.session_state.pop("key_once")
        st.warning(f"Private agent key for {name}. Copy it now. Never publish it or share your screen with it visible.")
        st.code(key)
        st.button("Hide key")
    with monitor.LOCK:
        names = sorted(monitor.SITES)
    if not names:
        st.stop()
    host = st.selectbox("Connected website", names, key="website")
    if not monitor.SITES[host].path:
        with st.expander("Start the agent", expanded=True):
            st.write("Set SOC_AGENT_KEY privately. For remote logs configure SOC_RECEIVER first. Keep the agent running.")
            st.code(f'python agent.py https://{host} "path/to/access.log"')
    st.caption("Keep the dashboard process running. Closing the tab is fine. Disconnecting keeps saved events.")
    confirm = st.checkbox("Confirm disconnection of "+host, key="confirm-"+host)
    if st.button("Disconnect website",disabled=not confirm):
        connections.disconnect(host)
        st.rerun()
    return host


def live(host):
    site = monitor.SITES.get(host)
    if not site:
        st.info("Website disconnected.")
        st.stop()
    with site.lock:
        checks = list(site.samples)
    if site.stop.is_set():
        st.warning("Proof missing. Disconnect and verify again. Showing saved records.")
    elif not connections.active(site):
        st.info("Waiting for verification. Ingestion paused. Showing saved records.")
    elif site.problem:
        st.warning("Check the log file and database. Retrying automatically.")
    else:
        source = site.path.name if site.path else "Agent receiver"
        st.text(f"{source} · Monitoring for new events · {site.skipped} skipped locally this session")
        if site.review:
            total, count = site.review
            st.caption(f"Latest background scan · {total:,} events · {count:,} findings with default rules"
                       if total else "Waiting for the first event. Visit your site to generate traffic.")
    if checks:
        with st.expander("Website health · "+checks[0]["state"]):
            st.caption("Checked every minute. Health checks are separate from log analysis.")
            st.dataframe(checks[:10], hide_index=True, width="stretch")
    return backend.recent(host)
