"""One connection policy. A configured PostgreSQL outage never redirects data to SQLite."""
from contextlib import contextmanager
from pathlib import Path
import json
import os
import re
import sqlite3
from uuid import uuid4

import psycopg
from psycopg import sql

DATA = Path(__file__).resolve().parent / "data"
RUN = re.compile(r"\d{8}-\d{6}-\d{6}-[0-9a-f]{8}")


def remote():
    return bool(os.getenv("SOC_DATABASE_URL") or os.getenv("SOC_POSTGRES") == "1")


def postgres():
    return psycopg.connect(os.getenv("SOC_DATABASE_URL",""), connect_timeout=6)


def backend():
    return "PostgreSQL" if remote() else "SQLite"


def schema(run):
    if not RUN.fullmatch(run):
        raise ValueError("Invalid run")
    return sql.Identifier("scan_"+run.replace("-","_"))


class ScanDB:
    """Run-scoped PostgreSQL schema with the same read interface as SQLite."""
    def __init__(self, run, create=False):
        name = schema(run)
        self.conn = postgres()
        try:
            if create:
                self.conn.execute(sql.SQL("CREATE SCHEMA {}").format(name))
            else:
                self.conn.execute("SET TRANSACTION READ ONLY")
            self.conn.execute(sql.SQL("SET LOCAL search_path TO {}").format(name))
        except Exception:
            self.close()
            raise

    def execute(self, query, args=()):
        query = query.replace("?", "%s")
        if query.startswith("SELECT") and "LIMIT" not in query and ("ORDER BY" in query or query=="SELECT detail FROM findings"):
            def stream():
                with self.conn.cursor(name="stream_"+uuid4().hex) as cur:
                    cur.execute(query,args)
                    yield from cur
            return stream()
        return self.conn.execute(query,args)

    def executescript(self, ddl):
        ddl = ddl.replace("PRAGMA application_id=1464615244;","").replace("BLOB","BYTEA")
        ddl = ddl.replace("line INTEGER","line BIGINT").replace("size INTEGER","size BIGINT")
        ddl = ddl.replace("findings(rank","findings(rowid BIGSERIAL PRIMARY KEY, rank")
        self.conn.execute(ddl)

    def write(self, table, columns, rows):
        if rows:
            with self.conn.cursor().copy(f"COPY {table} ({columns}) FROM STDIN") as pipe:
                for row in rows:
                    pipe.write_row(row)

    def commit(self):
        self.conn.commit()

    def close(self):
        self.conn.close()


def saved(folder):
    paths = []
    if remote():
        with postgres() as db:
            names = db.execute("SELECT nspname FROM pg_namespace WHERE left(nspname,5)='scan_'")
            paths = [folder/(name[5:].replace("_","-")+".pg") for name, in names
                     if RUN.fullmatch(name[5:].replace("_","-"))]
    return paths


def open_scan(path):
    if path.suffix==".pg":
        return ScanDB(path.stem)
    return sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True)


@contextmanager
def operational(table):
    """Mutable live events and an append-only review log, independent of immutable scans."""
    if table not in ("reviews","training_reviews","live_events","site_batches"):
        raise ValueError("Unsupported operational table")
    serial = "BIGSERIAL PRIMARY KEY" if remote() else "INTEGER PRIMARY KEY"
    if remote():
        db = postgres()
    else:
        DATA.mkdir(exist_ok=True)
        db = sqlite3.connect(DATA/"reviews.sqlite3",timeout=10)
    try:
        db.execute(f"CREATE TABLE IF NOT EXISTS {table}(id {serial}, case_key TEXT NOT NULL, payload TEXT NOT NULL)")
        db.execute(f"CREATE INDEX IF NOT EXISTS {table}_case ON {table}(case_key,id)")
        yield db
        db.commit()
    finally:
        db.close()


def review_history(key, entry=None, training=False):
    table = "training_reviews" if training else "reviews"
    mark = "%s" if remote() else "?"
    with operational(table) as db:
        if entry is not None:
            db.execute(f"INSERT INTO {table}(case_key,payload) VALUES ({mark},{mark})",
                       (key,json.dumps(entry)))
        rows = db.execute(f"SELECT payload FROM {table} WHERE case_key={mark} ORDER BY id DESC LIMIT 30",(key,))
        return [json.loads(v) for v, in rows]


def collect_batch(pending, keep):
    with operational("live_events") as db:
        with db.cursor().copy("COPY live_events(case_key,payload) FROM STDIN") as pipe:
            for payload, in pending:
                pipe.write_row(("feed",payload))
        if keep:
            db.execute("DELETE FROM live_events WHERE id <= (SELECT id FROM live_events ORDER BY id DESC LIMIT 1 OFFSET %s)",(keep,))


def recent_events(limit):
    with operational("live_events") as db:
        return db.execute("SELECT payload FROM live_events ORDER BY id DESC LIMIT %s",(limit,)).fetchall()
