"""Paged review for local run databases."""
from contextlib import closing
from datetime import datetime, timezone
import hashlib
from io import BytesIO
import subprocess
import sys
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile

import streamlit as st

import large
import storage
from incident import tools, linked


def page(label, total, size, key):
    pages = max(1, (total + size - 1)//size)
    if pages == 1:
        return 0
    number = st.number_input(f"{label} page of {pages:,}", 1, pages, key=key)
    return (number-1)*size


EXERCISES = {f"Batch investigation · {n:,} records": n for n in (100000, 1000000)}
EXERCISES["Saved batch exercises"] = -1
UPLOAD_LIMIT = 128 * 1024**2


LOG_TYPES = {".log", ".txt", ".jsonl"}


def desktop_enabled():
    return (sys.platform == "win32" and st.get_option("server.address") in {"127.0.0.1", "::1"}
            and st.context.ip_address is None)


def choose_local():
    """Only the desktop dialog supplies paths. Run Tk in its own main thread."""
    dialog = """
import tkinter as tk
from tkinter import filedialog
import json
root = tk.Tk()
root.withdraw()
root.attributes("-topmost", True)
files = filedialog.askopenfilenames(parent=root, title="Choose authorized logs for local analysis",
    filetypes=[("Log files", "*.log *.txt *.jsonl")])
root.destroy()
print(json.dumps(files))
"""
    result = subprocess.run([sys.executable, "-I", "-c", dialog], capture_output=True,
                            creationflags=subprocess.CREATE_NO_WINDOW, check=True)
    return tuple(Path(name) for name in json.loads(result.stdout))


def desktop_selection():
    if not desktop_enabled():
        return None
    if st.button("Choose files on this computer", type="primary"):
        try:
            chosen = choose_local()
            if chosen:
                if len(chosen) > 10 or any(p.suffix.lower() not in LOG_TYPES or not p.is_file()
                                            or p.is_symlink() for p in chosen):
                    st.error("Choose up to ten regular .log, .txt or .jsonl files.")
                    st.stop()
                st.session_state.local_paths = chosen
                st.session_state.pop("last_input", None)
        except (OSError, ValueError, subprocess.SubprocessError):
            st.error("The Windows file dialog could not open. Use the additional options below.")
    st.caption("Read up to ten files directly from disk · No upload size limit · LOG, TXT or JSONL")
    paths = st.session_state.get("local_paths")
    if not paths:
        return None
    if st.button("Clear selection"):
        st.session_state.pop("local_paths", None)
        st.session_state.pop("last_input", None)
        return None
    try:
        sizes = [p.stat().st_size for p in paths]
        for path, size in zip(paths, sizes):
            st.text(f"{path.name}  ·  {size / 1024**2:,.2f} MiB")
        if sum(sizes) <= 2 * 1024**2:
            # Use the existing in-memory review for small selections only.
            files = []
            for path, size in zip(paths, sizes):
                with path.open("rb") as stream:
                    content = stream.read(size+1)
                if len(content) != size:
                    raise OSError("Source changed")
                files.append(BytesIO(content))
            if not classify(files)[0]:
                return files, None
        return [], paths
    except OSError:
        st.error("A selected file changed or became unavailable. Clear it and select a closed log.")
        st.stop()


def intake():
    selected = desktop_selection()
    if selected is not None:
        return selected
    if desktop_enabled():
        with st.expander("Other options · drag and drop or inbox"):
            return browser_selection()
    return browser_selection()


def browser_selection():
    uploads = st.container().file_uploader("Select log files", type=["log", "txt", "jsonl"],
                               accept_multiple_files=True, key="logs")
    st.caption("Authorized UTF-8 files only · Up to 10 uploads, 128 MiB combined. "
               "For larger files, select directly on the local desktop or use data/inbox.")
    if uploads:
        if len(uploads) > 10 or sum(len(f.getbuffer()) for f in uploads) > UPLOAD_LIMIT:
            st.error("Select up to 10 files totaling 128 MiB or use data/inbox.")
            st.stop()
        return uploads, None
    large.INBOX.mkdir(parents=True, exist_ok=True)
    names = sorted(p.name for p in large.INBOX.iterdir() if p.suffix.lower() in LOG_TYPES
                   and p.is_file() and not p.is_symlink())
    st.button("Refresh files and runs")
    if names:
        name = st.selectbox("Files in data/inbox", names, index=None, placeholder="Select a local file")
        if name:
            return [], (large.INBOX / name,)
    return [], None


def classify(uploads):
    """Use a stable selection ID so previous results cannot appear under a new upload."""
    size = sum(len(f.getbuffer()) for f in uploads)
    disk = size > 2 * 1024**2
    count = 0
    digest = hashlib.sha256()
    for f in uploads:
        buf = f.getbuffer()
        digest.update(len(buf).to_bytes(8, "big"))
        digest.update(buf)
        if not disk:
            raw = bytes(buf)
            count += raw.count(b"\n") + int(bool(raw) and not raw.endswith(b"\n"))
            disk = count > 10000 or any(len(line)>8192 for line in raw.split(b"\n"))
    return disk, digest.hexdigest()


def combine(uploads, dest):
    with dest.open("xb") as stream:
        for f in uploads:
            block = f.getbuffer()
            stream.write(block)
            if block and block[-1] != 10:
                stream.write(b"\n")


def scan(options, uploads, local_files, count):
    bar = st.progress(0., "Preparing input")
    try:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"input.log"
            if count:
                large.synthetic(path, count)
            elif local_files:
                native = desktop_enabled() and local_files == st.session_state.get("local_paths")
                for item in local_files:
                    if (not item.is_file() or item.is_symlink() or item.suffix.lower() not in LOG_TYPES
                            or (not native and item.resolve().parent != large.INBOX.resolve())):
                        raise ValueError("Invalid input")
                path = local_files
            else:
                combine(uploads, path)
            target, _ = large.analyze(path, demo=bool(count), progress=lambda n,msg: bar.progress(n,text=msg),
                                      **options)
        return target.stem
    except (OSError, sqlite3.Error, storage.psycopg.Error, ValueError):
        bar.empty()
        st.error("Scan failed. Check free space, permissions and whether the input changed.")
        st.stop()


def history(statuses, count=0, selected=None):
    runs = {}
    for path in sorted(large.completed(large.RUNS)+storage.saved(large.RUNS),reverse=True):
        if selected and path.stem != selected:
            continue
        try:
            with closing(storage.open_scan(path)) as db:
                summary = json.loads(db.execute("SELECT detail FROM summary").fetchone()[0])
        except (sqlite3.Error, OSError, ValueError, TypeError):
            continue
        if bool(summary.get("synthetic")) != bool(count) or (count > 0 and summary["valid"] != count):
            continue
        runs[path.stem] = path
    if not runs:
        if selected:
            st.warning("This scan is unavailable. Run the analysis again.")
        elif count == -1:
            st.info("Generate a batch exercise first. Custom sizes generated from the CLI also appear here.")
        elif count:
            st.info("Generate an exercise to investigate a sign-in across two batches.")
        else:
            st.caption("Saved file scans appear here. Find generated exercises in SOC Simulation.")
        return
    key = f"history-{count}"
    if selected:
        st.session_state[key] = selected
    run = st.selectbox("Saved scan · UTC · newest first", list(runs), key=key)
    masked = st.checkbox("Mask identifiers in tables and reports", True, key=f"mask-{count}")
    try:
        with closing(storage.open_scan(runs[run])) as db:
            review(db, run, masked, statuses)
    except (sqlite3.Error, OSError):
        st.error("This scan is unavailable. Refresh the run list.")


def workspace(options, statuses, uploads=(), local_files=None, count=0):
    if count == -1:
        st.button("Refresh saved exercises")
        history(statuses, count=count)
        st.stop()
    if count:
        st.caption(f"Generate {count:,} valid events plus two rejected lines. "
                   "Each run saves a database scan. Settings apply to the next run.")
        if st.button("Generate and analyze", type="primary"):
            st.session_state[f"history-{count}"] = scan(options, (), None, count)
        history(statuses, count=count)
        st.stop()
    if not uploads and not local_files:
        st.session_state.pop("last_input", None)
        history(statuses)
        st.stop()
    if local_files:
        try:
            disk = True
            identity = tuple((p, info.st_size, info.st_mtime_ns)
                             for p in local_files for info in [p.stat()])
        except OSError:
            st.error("File no longer available. Refresh the list.")
            st.stop()
    else:
        disk, identity = classify(uploads)
    if disk:
        st.caption("This scan saves normalized records in the configured database. Settings apply to the next scan. "
                   "Clear the selection to browse previous scans.")
        if len(uploads or local_files)>1:
            st.caption("Evidence line numbers follow the combined file order.")
    else:
        st.caption("In-memory analysis · Clear the files to browse saved scans.")
    if st.button("Start analysis", type="primary"):
        st.session_state.pop("last_input", None)
        st.session_state.last_input = (identity, scan(options, uploads, local_files, 0) if disk else None)
    prior, saved = st.session_state.get("last_input", (None, None))
    if prior != identity:
        st.stop()
    if disk:
        history(statuses, selected=saved)
        st.stop()
    return identity


def review(db, run, masked, statuses):
    salt = st.session_state.setdefault("alias_key", secrets.token_bytes(32))

    def alias(field, value):
        if not value or not masked:
            return value
        tag = hashlib.blake2s((field+value).encode(), key=salt, digest_size=6).hexdigest()
        return field + "-" + tag

    columns = large.available(db)

    def table(rows):
        for row in rows:
            event = dict(zip(["line", *columns], row))
            for field in ("ip","account","session_id","url","event_id","device","geo","country","asset","resource"):
                if field not in event:
                    continue
                event[field] = alias(field, event[field])
            yield event

    stats = json.loads(db.execute("SELECT detail FROM summary").fetchone()[0])
    source = "Synthetic exercise" if stats.get("synthetic") else "Local scan"
    valid, excluded = stats["valid"], stats["excluded_duplicates"]
    st.subheader(source)
    st.caption(f"Review history · {storage.backend()}")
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
        rows = db.execute(f"SELECT line,{','.join(columns)} FROM events WHERE line>=? ORDER BY line LIMIT 100",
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
    key = f"{run}-{fid}-case-{masked}"
    st.write(f"Risk {item['risk']}/100 · Score {item['score']} / threshold {item['threshold']} · "
             f"{item['events']:,} matching records")
    st.caption(item["next_check"])
    st.caption(f"{item.get('confidence','Indicator')} · {item.get('reason','Rolling window')} · "
               f"{item.get('technique') or 'No ATT&CK mapping'}")
    if item.get("critical"):
        st.warning("Critical asset involved")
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
    candidates = (json.loads(d) for d, in db.execute("SELECT detail FROM findings"))
    timeline = linked(original,candidates)
    tools(report,timeline,run+"-"+str(fid)+"-"+str(masked))
