"""Read a continuous line stream. Store normalized events only."""
from contextlib import closing
from pathlib import Path
import json
import sqlite3
import sys

from events import frame, parse_log_line

DB = Path(__file__).resolve().parent / "data" / "triage.sqlite3"
LIMIT = 10000


def connect(path):
    path.parent.mkdir(exist_ok=True, parents=True)
    db = sqlite3.connect(path, timeout=10)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
    return db


def collect(stream, path=DB):
    accepted = skipped = 0
    with closing(connect(path)) as db:
        for line in stream:
            row = parse_log_line(line)
            if row is None:
                skipped += 1
                print(f"Skipped line {accepted + skipped}", file=sys.stderr, flush=True)
                continue
            with db:
                db.execute("INSERT INTO events(payload) VALUES (?)", (json.dumps(row),))
            accepted += 1
    return accepted, skipped


def recent(path=DB):
    with closing(connect(path)) as db:
        rows = db.execute("SELECT payload FROM events ORDER BY id DESC LIMIT ?", (LIMIT,)).fetchall()
    return frame([json.loads(r[0]) for r in reversed(rows)])


if __name__ == "__main__":
    good, bad = collect(sys.stdin.buffer)
    print(f"Stored {good} events, skipped {bad}")
