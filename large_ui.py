"""Paged review for local run databases."""
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile

import streamlit as st

import large
from case_report import pdf


def page(label, total, size, key):
    pages = max(1, (total + size - 1)//size)
    if pages == 1:
        return 0
    number = st.number_input(f"{label} page of {pages:,}", 1, pages, key=key)
    return (number-1)*size


def workspace(minutes, limits, dedup, varied, statuses):
    st.caption("Local disk only · Use closed, authorized UTF-8 files. Each scan saves a new SQLite "
               "database in data/runs. Detection settings apply to the next scan.")
    inbox = large.INBOX
    inbox.mkdir(parents=True, exist_ok=True)
    files = sorted(p.name for p in inbox.iterdir() if p.suffix.lower() in {".log",".jsonl",".txt"}
                   and p.is_file() and not p.is_symlink())
    demo = "Synthetic exercise · 100,000 records"
    source = st.selectbox("Place a file in data/inbox or use the exercise", [demo, *files])
    start, refresh = st.columns(2)
    refresh.button("Refresh files and runs")
    if start.button("Analyze entire file", type="primary"):
        bar = st.progress(0., "Preparing input")
        options = dict(progress=lambda n, msg: bar.progress(n, text=msg), minutes=minutes,
                       thresholds=limits, dedup=dedup, varied=varied)
        try:
            if source == demo:
                with tempfile.TemporaryDirectory() as folder:
                    path = Path(folder)/"exercise.jsonl"
                    large.synthetic(path, 100000)
                    target, _ = large.analyze(path, demo=True, **options)
            else:
                path = inbox / source
                if path.resolve().parent != inbox.resolve() or not path.is_file() or path.is_symlink():
                    raise ValueError("Invalid input")
                target, _ = large.analyze(path, **options)
            st.session_state.run_id = target.stem
        except (OSError, sqlite3.Error, ValueError):
            bar.empty()
            st.error("Scan failed. Check free space, read permissions and whether the input changed.")
    runs = {p.stem:p for p in large.completed(large.RUNS)}
    if not runs:
        st.info("Run the exercise to investigate a sign-in across two batches.")
        return
    run = st.selectbox("Saved scan · UTC · newest first", list(runs), key="run_id")
    masked = st.checkbox("Mask identifiers in tables and reports", True)
    try:
        uri = runs[run].resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            review(db, run, masked, statuses)
    except (sqlite3.Error, OSError):
        st.error("This scan is unavailable. Refresh the run list.")


def review(db, run, masked, statuses):
    salt = st.session_state.setdefault("alias_key", secrets.token_bytes(32))

    def alias(field, value):
        if not value or not masked:
            return value
        tag = hashlib.blake2s((field+value).encode(), key=salt, digest_size=6).hexdigest()
        return field + "-" + tag

    def table(rows):
        for row in rows:
            event = dict(zip(["line", *large.COLUMNS], row))
            for field in ("ip","account","session_id","url","event_id"):
                event[field] = alias(field, event[field])
            yield event

    stats = json.loads(db.execute("SELECT detail FROM summary").fetchone()[0])
    source = "Synthetic exercise" if stats.get("synthetic") else "Local scan"
    valid, excluded = stats["valid"], stats["excluded_duplicates"]
    st.subheader(source)
    for col, name, number in zip(st.columns(4), ["Analyzed", "Excluded repeats", "Rejected", "Findings"],
                                 [valid-excluded, excluded, stats["rejected"], stats["findings"]]):
        col.metric(name, f"{number:,}")
    st.caption(f"{stats['lines']:,} lines · {stats['bytes']/1048576:.1f} MiB · "
               f"{stats['batches']:,} batches · {stats['seconds']:.2f} s · "
               f"{stats['window_minutes']} min window · {stats['oversized']:,} oversized")
    with st.expander("Scan settings and rejected lines"):
        st.json(stats, expanded=False)
        if stats["rejected"]:
            pos = page("Rejects", stats["rejected"], 100, run+"reject")
            st.dataframe([dict(line=n, reason=r) for n,r in db.execute(
                "SELECT * FROM rejects ORDER BY line LIMIT 100 OFFSET ?", (pos,))], hide_index=True)
    if st.toggle("Explore stored records including repeats"):
        first = st.number_input("Starting source line", 1, max(1, stats["lines"]), key=run+"line")
        rows = db.execute(f"SELECT line,{','.join(large.COLUMNS)} FROM events WHERE line>=? ORDER BY line LIMIT 100",
                          (first,))
        st.dataframe(list(table(rows)), hide_index=True)
    if not stats["findings"]:
        st.info("No findings under the saved settings.")
        return
    start = page("Findings", stats["findings"], 25, run+"findings")
    findings = []
    for fid, data in db.execute("SELECT rowid,detail FROM findings ORDER BY rank,risk DESC,rowid LIMIT 25 OFFSET ?",
                                (start,)):
        original = json.loads(data)
        item = dict(original, entity=alias(original["group"], original["entity"]))
        findings.append((fid, original, item))
    choice = st.selectbox("Finding", range(len(findings)), key=f"{run}-{start}",
                          format_func=lambda i: " · ".join(str(findings[i][2][k])
                                                          for k in ("priority","rule","entity")))
    fid, original, item = findings[choice]
    key = f"{run}-{fid}-case"
    st.write(f"Risk {item['risk']}/100 · Score {item['score']} / threshold {item['threshold']} · "
             f"{item['events']:,} matching records")
    st.caption(item["next_check"])
    offset = page("Evidence", item["events"], 100, key+"page")
    rows = list(table(large.evidence(db, original, offset)))
    st.dataframe(rows, hide_index=True)
    incident = dict(status=st.selectbox("Status", statuses, key=key+"status"),
                    owner=st.text_input("Analyst alias", max_chars=60, key=key+"owner"),
                    notes=st.text_area("Notes · exclude personal information", max_chars=1500, key=key+"notes"))
    coverage = f"JSON includes matches {offset+1}-{offset+len(rows)} of {item['events']}."
    st.caption(coverage + " Export notes before switching findings. PDF previews up to eight matches.")
    report = dict(stats, source=source, generated_utc=datetime.now(timezone.utc).isoformat(),
                  incident=incident, finding=item, masked=masked, coverage=coverage,
                  context=[dict(r,evidence="Match") for r in rows])
    st.download_button("Download PDF summary", pdf(report), "scan.pdf", "application/pdf")
    st.download_button("Download investigation report", json.dumps(report, indent=2),
                       "scan.json", "application/json")
