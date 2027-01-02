"""Single-tenant operations journal. Each deployment owns a separate directory and key."""
from contextlib import closing, contextmanager
from pathlib import Path
import hmac
import json
import os
import sqlite3
import time

import collector
import storage

ROOT = Path(os.getenv("WLA_HOME", storage.DATA / "operations"))
SCHEMA = """
CREATE TABLE IF NOT EXISTS signals(id INTEGER PRIMARY KEY AUTOINCREMENT,event INTEGER,origin TEXT,
 ip TEXT,stamp TEXT,kind TEXT,mode TEXT,reason TEXT,UNIQUE(event,kind,mode));
CREATE INDEX IF NOT EXISTS signal_link ON signals(origin,ip,kind,stamp);
CREATE TABLE IF NOT EXISTS traffic(origin TEXT,ip TEXT,minute INTEGER,amount INTEGER,PRIMARY KEY(origin,ip,minute));
CREATE TABLE IF NOT EXISTS suppression(rule TEXT,origin TEXT,entity TEXT,last INTEGER,until_time INTEGER,
 PRIMARY KEY(rule,origin,entity));
CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY,v TEXT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ref TEXT UNIQUE,
 received INTEGER, stamp TEXT, origin TEXT, ip TEXT, account TEXT, device TEXT,
 source TEXT, payload TEXT, mac TEXT);
CREATE INDEX IF NOT EXISTS timeline ON events(stamp);
CREATE INDEX IF NOT EXISTS received ON events(received);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT UNIQUE,
 created INTEGER, rule TEXT, priority TEXT, entity TEXT, detail TEXT,
 status TEXT DEFAULT 'Open', owner TEXT DEFAULT '', note TEXT DEFAULT '');
DROP INDEX IF EXISTS lifecycle;
CREATE INDEX IF NOT EXISTS by_status ON alerts(status,id);
CREATE INDEX IF NOT EXISTS by_review_due ON alerts(status,priority,created);
CREATE INDEX IF NOT EXISTS by_creation ON alerts(created);
CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY AUTOINCREMENT, alert INTEGER NOT NULL,
 at INTEGER NOT NULL, actor TEXT NOT NULL, status TEXT NOT NULL, owner TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS by_incident ON reviews(alert,id);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at INTEGER,actor TEXT,action TEXT);
CREATE TABLE IF NOT EXISTS reports(period TEXT PRIMARY KEY, created INTEGER, summary TEXT);
CREATE TABLE IF NOT EXISTS outbox(alert INTEGER,channel TEXT,attempt INTEGER DEFAULT 0,
 due INTEGER DEFAULT 0, PRIMARY KEY(alert,channel));
"""


def migrate(db):
    """Upgrade an unnumbered journal atomically. Never downgrade a newer journal."""
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version > 1:
        raise ValueError("Newer journal schema. Use a compatible application.")
    if version == 0:
        indexes = "".join(f"CREATE INDEX IF NOT EXISTS by_{field} ON events({field},id);"
                          for field in ("ip","account","device","source","origin"))
        try:
            db.executescript("BEGIN IMMEDIATE;" + SCHEMA + indexes +
                             "CREATE INDEX IF NOT EXISTS rule_entity ON alerts(rule,entity,created);"
                             "PRAGMA user_version=1; COMMIT;")
        except sqlite3.Error:
            db.rollback()
            raise


@contextmanager
def database(root=None):
    folder = root or ROOT
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(folder / "journal.db", timeout=20)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        migrate(db)
        with db:
            yield db


def get(db, name, default=None):
    row = db.execute("SELECT v FROM state WHERE k=?", (name,)).fetchone()
    return json.loads(row[0]) if row else default


def put(db, name, value):
    db.execute("INSERT OR REPLACE INTO state VALUES (?,?)", (name,json.dumps(value)))


def audit(db, actor, action):
    db.execute("INSERT INTO audit VALUES (?,?,?,?)", (None,int(time.time()),actor,action))


def sign(*fields):
    key = bytes.fromhex(os.environ["WLA_EVIDENCE_KEY"])
    if len(key) != 32:
        raise ValueError("Expected 32-byte evidence key")
    return hmac.digest(key,json.dumps(fields,ensure_ascii=True).encode(),"sha256").hex()


def ingest(db, origin, pairs):
    now = int(time.time())
    before = db.total_changes
    for identifier, row in pairs:
        ref = origin + ":" + str(identifier)
        payload = json.dumps(row,sort_keys=True)
        values = (ref,now,row["timestamp"],origin,row["ip"],row.get("account",""),
                  row.get("device",""),row["source"],payload)
        db.execute("INSERT INTO events VALUES(NULL,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(ref) DO NOTHING",
                   (*values,sign(*values)))
    accepted = db.total_changes-before
    if accepted:
        put(db,"last_input/"+origin,now)
    return accepted


def verified(row):
    return hmac.compare_digest(row["mac"],sign(*tuple(row)[1:-1]))


def pull(db, table):
    cursor = get(db,table,0)
    sites = table == "site_batches"
    if not sites and table != "live_events":
        raise ValueError("Unknown source")
    limit = 4 if sites else 1000
    if storage.remote() or sites:
        mark = "%s" if storage.remote() else "?"
        with storage.operational(table) as source:
            if storage.remote():
                # Wait for concurrent inserts to commit before advancing the serial cursor.
                source.execute(f"LOCK TABLE {table} IN SHARE MODE")
            if sites:
                query = "SELECT id,case_key,payload FROM site_batches WHERE id>? ORDER BY id LIMIT ?"
            else:
                query = "SELECT id,case_key,payload FROM live_events WHERE id>? ORDER BY id LIMIT ?"
            rows = source.execute(query.replace("?",mark),(cursor,limit)).fetchall()
    else:
        with closing(collector.connect(collector.DB)) as source:
            rows = source.execute("SELECT id,'feed',payload FROM events WHERE id>? ORDER BY id LIMIT 1000",(cursor,)).fetchall()
    for number,key,payload in rows:
        if sites:
            ingest(db,"site/"+key.split(":")[0],((f"{number}/{i}",r) for i,r in enumerate(json.loads(payload))))
        else:
            ingest(db,"collector",[(number,json.loads(payload))])
    if rows and rows[0][0]>cursor+1:
        put(db,"source_gap",int(time.time()))
        audit(db,"worker",f"Non-contiguous IDs in {table}: {cursor} to {rows[0][0]}")
    if rows:
        put(db,table,rows[-1][0])
    return len(rows)==limit


FIELDS = ("ip","account","device","origin","source")


def search(db, field, value, before=2**63-1):
    return matching(db,{field:value},before)


def matching(db, filters, before=2**63-1):
    from datetime import date, datetime, timedelta, timezone
    if not 0 < before <= 2**63-1 or filters.keys() - set(FIELDS) - {"start","end"}:
        raise ValueError("Invalid filters")
    query = "SELECT * FROM events WHERE id<?"
    args = [before]
    for key in FIELDS:
        if filters.get(key):
            query += f" AND {key}=?"
            args.append(filters[key])
    if filters.get("start") and filters.get("end") and filters["start"] > filters["end"]:
        raise ValueError("Reversed dates")
    for name,clause in (("start"," AND stamp>=?"),("end"," AND stamp<?")):
        if filters.get(name):
            day = date.fromisoformat(filters[name])
            if day.isoformat()!=filters[name]:
                raise ValueError("Expected YYYY-MM-DD")
            bound = datetime.combine(day,datetime.min.time(),tzinfo=timezone.utc)
            if name=="end":
                bound += timedelta(days=1)
            query += clause
            args.append(bound.isoformat(timespec="milliseconds"))
    for row in db.execute(query+" ORDER BY id DESC LIMIT 50",args):
        yield dict(id=row["id"],origin=row["origin"],valid=verified(row),event=json.loads(row["payload"]))


def snapshot(source, destination):
    # Restore uses the same operation into a fresh directory. Never overwrite a live file.
    with closing(sqlite3.connect(source.resolve().as_uri()+"?mode=ro",uri=True)) as src:
        destination.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with destination.open("xb"):
            pass
        with closing(sqlite3.connect(destination)) as copy:
            copy.row_factory = sqlite3.Row
            src.backup(copy)
            verify_journal(copy)


def verify_journal(db):
    if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise ValueError("Invalid snapshot")
    for row in db.execute("SELECT * FROM events"):
        if not verified(row):
            raise ValueError("Evidence mismatch")
