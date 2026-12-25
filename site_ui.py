"""Local operator controls. Only allow fixed HTTPS probes after a proof challenge."""
import http.client
import os
import secrets
import streamlit as st

import backend
import monitor


def select_site():
    if st.get_option("server.address") not in {"127.0.0.1", "::1"} and os.getenv("SOC_COMPOSE_LOCAL")!="1":
        st.warning("Start the private dashboard on 127.0.0.1 for website monitoring.")
        st.stop()
    st.caption("For sites you administer. A verified URL provides health checks. "
               "An authorized agent supplies actual log events.")
    with st.expander("Connect website",expanded=not monitor.SITES):
        url = st.text_input("HTTPS homepage", placeholder="https://your-domain.example")
        if st.button("Create verification code"):
            try:
                st.session_state.challenge = (monitor.domain(url),secrets.token_urlsafe(32))
            except ValueError as exc:
                st.error(str(exc))
        if "challenge" in st.session_state:
            host, token = st.session_state.challenge
            st.write("Publish only the code below as plain text at this exact URL. Keep the file in place.")
            st.code("https://"+host+monitor.PROOF)
            st.code(token)
            if st.button("Verify and connect"):
                try:
                    if monitor.domain(url)!=host:
                        raise ValueError()
                    backend.start()
                    secret = monitor.connect(host,token)
                    del st.session_state.challenge
                    st.session_state.website = host
                    st.session_state.key_once = secret
                except (ValueError,OSError,http.client.HTTPException):
                    st.error("Verify the homepage, public IPv4 address, TLS certificate, code and local port 8765.")
        st.caption("Reconnecting rotates the key. The local receiver runs while this dashboard process is running.")
    if "key_once" in st.session_state:
        st.warning("Private agent key. Copy it now and hide it before presenting. Never put this in the verification file.")
        st.code(st.session_state.pop("key_once"))
        if st.button("Hide key"):
            st.rerun()
    with monitor.LOCK:
        names = sorted(monitor.SITES)
    if not names:
        st.info("Connect your website here or choose Local shop for a self-contained exercise.")
        st.stop()
    host = st.selectbox("Connected website",names,key="website")
    if st.button("Disconnect website"):
        monitor.disconnect(host)
        st.rerun()
    with st.expander("Send logs automatically"):
        st.write("Set SOC_AGENT_KEY privately in a second terminal. Start the agent on a sanitized log. "
                 "Only new lines are sent by default. See OPERATIONS.md for remote hosts.")
        st.code(f'python agent.py https://{host} "path/to/access.log"')
    return host


def live(host):
    site = monitor.SITES.get(host)
    if not site:
        st.info("Website disconnected.")
        st.stop()
    with site.lock:
        checks = list(site.samples)
    if checks:
        st.write("Latest health check · "+checks[0]["state"])
        st.dataframe(checks[:10],hide_index=True,width="stretch")
    else:
        st.caption("Checking site…")
    if site.stop.is_set():
        st.warning("Monitoring paused. Verify the site again to accept events.")
    st.caption("Health checks every minute · Response time includes DNS and TLS · Header names are advisory.")
    return backend.recent(host)
