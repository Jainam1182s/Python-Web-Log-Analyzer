"""Generated public replay and optional local-only minute counts."""

def synthetic():
    rows = []
    for minute in range(60):
        burst = max(0, 9 - abs(minute - 38))
        rows.append([0, 48 + minute * 17 % 31 + burst * 6, minute % 7,
                     minute % 4 + burst * 2, max(0, burst - 4) * 4])
    return dict(start=29858940, rows=rows, name="Synthetic storefront",
                credit="Generated offline", license="Synthetic exercise",
                note="One hour of simulated HTTP responses")
from pathlib import Path
import json

CREDITS = {
    "shop": ("Polish online shop", "© 2026 Grzegorz Chodak", "CC BY 4.0",
             "7 December 2025 local time in Poland"),
    "oc": ("OpenCitations", "Mario Petrella and Arcangelo Massari", "CC0 1.0",
           "January 2026 CSV excerpt"),
    "sis": ("Charles University", "Martin Maňásek and Petr Tůma", "CC BY 4.0",
            "Anonymized Student Information System workload sample"),
    "nasa": ("NASA Kennedy", "Jim Dumoulin, Martin Arlitt and Carey Williamson",
             "Internet Traffic Archive", "General traffic patterns only"),
}


def datasets():
    raw = json.loads(Path(__file__).with_name("traffic.json").read_text(encoding="ascii"))
    if set(raw) != set(CREDITS):
        raise ValueError("Unexpected archive list")
    public = {}
    for key, (name, credit, license_name, note) in CREDITS.items():
        start, rows = raw[key]
        if type(start) is not int or not 13000000 < start < 30000000:
            raise ValueError("Invalid UTC minute")
        if not 1 <= len(rows) <= 225 or any(
            type(row) is not list or len(row) != 5 or
            any(type(n) is not int or not 0 <= n <= 100000 for n in row)
            for row in rows
        ):
            raise ValueError("Expected five numeric status counters per minute")
        public[key] = dict(start=start, rows=rows, name=name, credit=credit,
                           license=license_name, note=note)
    return public


def show_replay():
    import pandas as pd
    import streamlit as st

    data = {"synthetic": synthetic()}
    if Path(__file__).with_name("traffic.json").is_file():
        data.update(datasets())
    key = st.selectbox("Archive", list(data), format_func=lambda k: data[k]["name"])
    selected = data[key]
    df = pd.DataFrame(selected["rows"], columns=["1xx", "2xx", "3xx", "4xx", "5xx"])
    df.index = pd.date_range(pd.to_datetime(selected["start"], unit="m", utc=True),
                             periods=len(df), freq="min")
    st.caption(selected["name"] + " · UTC")
    st.caption(selected["note"] + " · " + selected["credit"] + " · " + selected["license"])
    if key != "synthetic":
        st.caption("Local demonstration only · Aggregate counts · See local DATA_SOURCES.md for credits and terms.")
    step = st.select_slider("Minutes per update", options=[1, 5, 15], value=5)
    state = st.session_state
    if state.get("history_key") != key:
        state.history_key, state.minute, state.playing = key, len(df), False
    play, pause, peak, reset = st.columns(4)
    if play.button("Play / resume"):
        if state.minute == len(df):
            state.minute = 0
        state.playing = True
    if pause.button("Pause"):
        state.playing = False
    if peak.button("Peak errors"):
        state.minute = int((df["4xx"] + df["5xx"]).argmax()) + 1
        state.playing = False
    if reset.button("Full sample"):
        state.minute, state.playing = len(df), False

    @st.fragment(run_every=1 if state.playing else None)
    def update():
        if state.playing:
            state.minute = min(len(df), state.minute + step)
            if state.minute == len(df):
                state.playing = False
                st.rerun()
        view = df.iloc[:state.minute]
        st.progress(len(view)/len(df), text=f"Through {view.index[-1]:%Y-%m-%d %H:%M} UTC")
        values = [view.sum().sum(), view["4xx"].sum(), view["5xx"].sum()]
        cols = st.columns(4)
        for col, title, value in zip(cols, ["Requests", "4xx responses", "5xx responses"], values):
            col.metric(title, f"{value:,}")
        total, client, server = values
        cols[3].metric("Error share", f"{100*(client+server)/max(total,1):.1f}%")
        st.bar_chart(pd.DataFrame({"Other responses": view.iloc[:, :3].sum(axis=1),
                                   "4xx + 5xx": view["4xx"] + view["5xx"]}),
                     color=["#ffad71", "#53d5be"], stack=True)
        st.caption("Errors can have benign causes. These totals cannot identify a client or confirm an attack.")
    update()
