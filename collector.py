"""Read a continuous line stream. Store normalized events only."""
from contextlib import closing
from pathlib import Path
import argparse
import json
import sqlite3
import sys
import storage
from contextlib import nullcontext

from events import frame, parse_log_line, bounded_lines

DB = Path(__file__).resolve().parent / "data" / "triage.sqlite3"
LIMIT = 10000


def connect(path):
    path.parent.mkdir(exist_ok=True, parents=True)
    db = sqlite3.connect(path, timeout=10)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
    return db


def collect(stream, path=DB, *, batch=1, keep=None):
    if not 1 <= batch <= 5000 or (keep is not None and keep < 1):
        raise ValueError("Use batches of 1–5000 and positive retention")
    pending = []

    def commit():
        if db is None:
            storage.collect_batch(pending,keep)
            pending.clear()
            return
        with db:
            db.executemany("INSERT INTO events(payload) VALUES (?)", pending)
            if keep is not None:
                db.execute("DELETE FROM events WHERE id <= (SELECT id FROM events "
                           "ORDER BY id DESC LIMIT 1 OFFSET ?)", (keep,))
        pending.clear()

    accepted = skipped = 0
    with (nullcontext(None) if path == DB and storage.remote() else closing(connect(path))) as db:
        for line in stream:
            row = parse_log_line(line)
            if row is None:
                skipped += 1
                print(f"Skipped line {accepted + skipped}", file=sys.stderr, flush=True)
                continue
            pending.append((json.dumps(row),))
            accepted += 1
            if len(pending) == batch:
                commit()
        if pending:
            commit()
    return accepted, skipped


def recent(path=DB):
    if path == DB and storage.remote():
        return frame([json.loads(v) for v, in reversed(storage.recent_events(LIMIT))])
    with closing(connect(path)) as db:
        rows = db.execute("SELECT payload FROM events ORDER BY id DESC LIMIT ?", (LIMIT,)).fetchall()
    return frame([json.loads(r[0]) for r in reversed(rows)])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--batch", type=int, default=1, help="Flush every N valid events or at EOF")
    cli.add_argument("--keep-events", type=int, help="Remove older events after each commit")
    args = cli.parse_args()
    lines = (raw or b"" for raw in bounded_lines(sys.stdin.buffer))
    good, bad = collect(lines, batch=args.batch, keep=args.keep_events)
    print(f"Stored {good} events, skipped {bad}")
