"""Local file -> indexed run database -> strongest windows. No browser upload."""
import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from functools import lru_cache
from ipaddress import ip_address
from itertools import groupby
import json
from pathlib import Path
import re
import sqlite3
from collections import namedtuple
import storage
from behavior import inspect_events, POLICY
import tempfile
from time import monotonic
from uuid import uuid4

from analyzer import RULES, strongest
from events import BASE_FIELDS, FIELDS, normalize, bounded_lines, MAX_LINE
from triage import ATTACK, DISTINCT, risk

DATA = Path(__file__).resolve().parent / "data"
INBOX, RUNS = DATA / "inbox", DATA / "runs"
BATCH = 5000
COLUMNS = BASE_FIELDS + ["event_id"] + FIELDS[len(BASE_FIELDS):]
Record = namedtuple("Record", ["line"]+COLUMNS)
RULE_MAP = {rule[0]: rule for rule in RULES}


# Only status-based access rules and session correlation can match web requests.
# Keep normal traffic in the timeline while avoiding unused rule index entries.
STATUSES = sorted({v for _, source, values, *_ in RULES if source == "access" for v in values})
CANDIDATE = f"(source<>'access' OR session_id<>'' OR status IN ({','.join(map(str, STATUSES))}))"


def records(stream):
    """Drain an oversized physical line without materializing its entire contents."""
    @lru_cache(maxsize=2048, typed=True)
    def parsed_ip(value):
        return str(ip_address(value))

    for raw in bounded_lines(stream):
        if raw is None:
            yield None, "oversized"
            continue
        try:
            row = normalize(raw.decode("utf8"), track_id=True, parse_ip=parsed_ip)
            row["url"].encode("utf8")
            yield row, ""
        except (ValueError, TypeError, KeyError, OverflowError, AttributeError, RecursionError):
            yield None, "invalid"


def ingest(db, path, progress, batch):
    paths = path if isinstance(path, (tuple, list)) else (path,)
    snapshots = [p.stat() for p in paths]
    total = sum(info.st_size for info in snapshots)
    consumed = 0
    db.executescript("""
        PRAGMA application_id=1464615244;
        CREATE TABLE rejects(line INTEGER PRIMARY KEY, reason TEXT);
        CREATE TABLE events(line INTEGER PRIMARY KEY, fingerprint BLOB, active INTEGER DEFAULT 1,
          timestamp TEXT, source TEXT, ip TEXT, account TEXT, session_id TEXT, action TEXT,
          method TEXT, url TEXT, status INTEGER, size INTEGER, protocol TEXT, event_id TEXT, provider TEXT,
          device TEXT, country TEXT, geo TEXT, privileged INTEGER, asset TEXT, criticality TEXT,
          resource TEXT, records BIGINT);
        CREATE TABLE findings(rank INTEGER, risk INTEGER, detail TEXT);
        CREATE TABLE summary(detail TEXT);
    """)
    insert = "INSERT INTO events(line,fingerprint," + ",".join(COLUMNS) + ") VALUES (" + ",".join(
        "?" for _ in range(len(COLUMNS)+2)) + ")"
    pending, rejects = [], []
    start = monotonic()
    line = valid = oversized = memory = batches = 0

    def flush():
        nonlocal batches, memory
        if isinstance(db, storage.ScanDB):
            db.write("events","line,fingerprint,"+",".join(COLUMNS),pending)
            db.write("rejects","line,reason",rejects)
        else:
            with db:
                db.executemany(insert, pending)
                db.executemany("INSERT INTO rejects VALUES (?,?)", rejects)
        batches += 1
        pending.clear()
        rejects.clear()
        memory = 0
        rate = line / max(monotonic()-start, .001)
        progress(.65 * min(1, (consumed + stream.tell())/max(total, 1)),
                 f"Reading · {line:,} lines · {rate:,.0f} lines/s · batch {batches}")

    for path, before in zip(paths, snapshots):
        with path.open("rb") as stream:
            for line, (row, error) in enumerate(records(stream), line+1):
                if error:
                    rejects.append((line, error))
                    oversized += error == "oversized"
                else:
                    values = tuple(row[key] for key in COLUMNS)
                    content = json.dumps(values).encode()
                    memory += len(content)
                    pending.append((line, sha256(content).digest(), *values))
                    valid += 1
                if len(pending)+len(rejects) >= batch or memory >= 8*1024**2:
                    flush()
            if pending or rejects:
                flush()
            consumed += stream.tell()
            if stream.tell() != before.st_size or path.stat().st_mtime_ns != before.st_mtime_ns:
                raise ValueError("File changed. Use a closed snapshot.")
    return dict(lines=line, valid=valid, rejected=line-valid, oversized=oversized,
                batches=batches, bytes=total)


def index_events(db, dedup):
    db.execute("CREATE INDEX fingerprints ON events(fingerprint)")
    # Keep every row for traceability. The first line wins even across batches.
    # Walk the covering index in fingerprint/line order instead of doing random
    # lookups across the entire index for every arriving event.
    repeats_sql = """SELECT line FROM (
        SELECT line, fingerprint, lag(fingerprint) OVER (ORDER BY fingerprint,line) AS prev
        FROM events INDEXED BY fingerprints) WHERE fingerprint=prev"""
    if isinstance(db, storage.ScanDB):
        repeats_sql = repeats_sql.replace(" INDEXED BY fingerprints","")
    if dedup:
        repeats = db.execute(f"UPDATE events SET active=0 WHERE line IN ({repeats_sql})").rowcount
    else:
        repeats = db.execute(f"SELECT count(*) FROM ({repeats_sql})").fetchone()[0]
    db.execute("DROP INDEX fingerprints")
    db.execute(f"CREATE INDEX types ON events(source,status,action) WHERE {CANDIDATE}")
    db.execute("CREATE INDEX timeline ON events(timestamp,line)")
    for key in {r[3] for r in RULES}:
        db.execute(f"CREATE INDEX by_{key} ON events({key},timestamp,line) WHERE {key}<>'' AND {CANDIDATE}")
    return repeats


def predicate(rule):
    if rule not in RULE_MAP.values():
        raise ValueError("Unknown scan rule")
    _, source, values, key, *_ = rule
    where = f"{CANDIDATE} AND active=1 AND {key}<>''"
    if source == "*":
        return where, []
    field = "status" if source == "access" else "action"
    marks = ",".join("?" for _ in values)
    return f"{where} AND source=? AND {field} IN ({marks})", [source, *values]


def scan(db, rule, minimum, window, varied):
    name, _, _, key, _, priority, advice = rule
    guard = varied and name == "Missing paths"
    distinct = "url" if guard else DISTINCT.get(name, "ip")
    where, params = predicate(rule)
    rows = db.execute(f"""SELECT {key},timestamp,line,action,{distinct},ip FROM events
                          WHERE {where} ORDER BY {key},timestamp,line""", params)
    for entity, group in groupby(rows, key=lambda r: r[0]):
        stream = ((datetime.fromisoformat(t), n, action, value, ip)
                  for _, t, n, action, value, ip in group)
        best = strongest(stream, name, minimum, window, guard)
        if best:
            score, first, last, count, ips = best
            detail = dict(rule=name, priority=priority, group=key, entity=entity, events=count,
                          threshold=minimum, score=score, ips=ips, next_check=advice,
                          technique=ATTACK.get(name, ""), risk=risk(priority, score, minimum, ips),
                          start=first[0].isoformat(timespec="milliseconds"), first=first[1],
                          end=last[0].isoformat(timespec="milliseconds"), last=last[1])
            db.execute("INSERT INTO findings(rank,risk,detail) VALUES (?,?,?)",
                       ({"High":0,"Medium":1,"Low":2}[priority], detail["risk"], json.dumps(detail)))


def behavior_scan(db, minutes):
    rows = db.execute(f"SELECT line,{','.join(COLUMNS)} FROM events WHERE active=1 ORDER BY timestamp,line")
    stream = (Record(line,datetime.fromisoformat(stamp),*fields) for line,stamp,*fields in rows)
    for detail in inspect_events(stream,minutes):
        for key in ("start","end"):
            detail[key] = detail[key].isoformat(timespec="milliseconds")
        db.execute("INSERT INTO findings(rank,risk,detail) VALUES (?,?,?)",
                   (0 if detail["priority"]=="High" else 1,detail["risk"],json.dumps(detail)))


def available(db):
    return [v[0] for v in db.execute("SELECT * FROM events LIMIT 0").description if v[0] in COLUMNS]


def evidence(db, item, offset=0, limit=100):
    columns = available(db)
    if "lines" in item:
        ids = item["lines"][offset:offset+limit]
        if not ids:
            return []
        marks = ",".join("?" for _ in ids)
        return list(db.execute(f"SELECT line,{','.join(columns)} FROM events WHERE line IN ({marks}) ORDER BY timestamp,line",ids))
    rule = RULE_MAP[item["rule"]]
    where, params = predicate(rule)
    return db.execute(f"""SELECT line,{','.join(columns)} FROM events WHERE {where}
        AND {rule[3]}=? AND (timestamp,line)>=(?,?) AND (timestamp,line)<=(?,?)
        ORDER BY timestamp,line LIMIT ? OFFSET ?""",
        (*params, item["entity"], item["start"], item["first"], item["end"], item["last"],
         limit, offset)).fetchall()


def analyze(path, folder=None, *, minutes=5, thresholds=None, dedup=True, varied=True,
            progress=lambda fraction, text: None, batch=BATCH, demo=False):
    pg = storage.remote() and folder is None
    folder = folder or RUNS
    folder.mkdir(parents=True, exist_ok=True)
    start = monotonic()
    run = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f-") + uuid4().hex[:8]
    target = folder / (run + (".pg" if pg else ".sqlite3"))
    limits = {r[0]: (thresholds or {}).get(r[0], r[4]) for r in RULES}
    if not 1 <= minutes <= 60 or not all(1 <= v <= 100 for v in limits.values()):
        raise ValueError("Invalid detection settings")
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        partial = Path(tmp) / "working.sqlite3"
        with closing(storage.ScanDB(run,create=True) if pg else sqlite3.connect(partial)) as db:
            if not pg:
                db.execute("PRAGMA temp_store=FILE")
                db.execute("PRAGMA cache_size=-32768")
            stats = ingest(db, path, progress, batch)
            progress(.65, "Indexing events and identifying repeated records")
            repeats = index_events(db, dedup)
            for i, rule in enumerate(RULES):
                progress(.72 + .23*i/len(RULES), f"Rule {i+1}/{len(RULES)} · {rule[0]}")
                scan(db, rule, limits[rule[0]], timedelta(minutes=minutes), varied)
            progress(.96,"Correlating identity, web and API behavior")
            behavior_scan(db, minutes)
            db.execute("CREATE INDEX severity ON findings(rank,risk DESC)")
            stats.update(run=run, behavior_policy=POLICY, synthetic=demo, duplicates=repeats, excluded_duplicates=repeats if dedup else 0,
                         window_minutes=minutes, thresholds=limits, minimum_404_paths=2 if varied else 1,
                         deduplicate=dedup, findings=db.execute("SELECT count(*) FROM findings").fetchone()[0],
                         seconds=round(monotonic()-start, 2))
            db.execute("INSERT INTO summary VALUES (?)", (json.dumps(stats),))
            db.commit()
        if not pg:
            partial.rename(target)
    progress(1., "Complete")
    return target, stats


def completed(folder):
    return sorted((p for p in folder.glob("*.sqlite3") if p.is_file() and not p.is_symlink()
                   and re.fullmatch(r"\d{8}-\d{6}-\d{6}-[a-f0-9]{8}\.sqlite3", p.name)), reverse=True)


def retain(folder, keep):
    if keep < 1:
        raise ValueError("Keep at least one completed run")
    for old in completed(folder)[keep:]:
        with closing(sqlite3.connect(old.resolve().as_uri()+"?mode=ro", uri=True)) as db:
            if db.execute("PRAGMA application_id").fetchone()[0] != 1464615244:
                continue
            if json.loads(db.execute("SELECT detail FROM summary").fetchone()[0])["run"] != old.stem:
                continue
        old.unlink()


def synthetic(path, count):
    """A sign-in spanning the first batch boundary, one retry and two bad lines."""
    if count < 10000:
        raise ValueError("Use at least 10000 records")
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with path.open("xb") as f:
        for i in range(count):
            stamp = (start + timedelta(milliseconds=i)).isoformat(timespec="milliseconds")
            if BATCH-2 <= i <= BATCH+1:
                action = "success" if i == BATCH+1 else "failure"
                line = json.dumps(dict(source="auth", account="lab-01", action=action,
                                       timestamp=stamp, ip="192.0.2.7", event_id=str(i)))
            elif i == count-1:
                line = first
            else:
                line = ('{"timestamp":"%s","ip":"192.0.2.%d","source":"access",'
                        '"status":200,"url":"/item/%d"}' % (stamp, 1+i%200, i%80))
            if i == 0:
                first = line
            f.write(line.encode()+b"\n")
        f.write(b"invalid\n"+b"x"*(MAX_LINE+1)+b"\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    inputs = cli.add_mutually_exclusive_group(required=True)
    inputs.add_argument("file", nargs="?", type=Path)
    inputs.add_argument("--demo", type=int, help="Generate at least 10000 synthetic records")
    cli.add_argument("--keep-runs", type=int, help="Delete older run databases after success")
    args = cli.parse_args()
    if args.keep_runs and storage.remote():
        cli.error("Automatic file retention applies only to SQLite. Use a database retention policy.")
    if args.keep_runs is not None and args.keep_runs < 1:
        cli.error("Keep at least one run")
    if args.demo is not None and args.demo < 10000:
        cli.error("Use at least 10000 records")

    def show(fraction, message):
        print(f"{fraction:5.1%} {message}", flush=True)

    if args.demo:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"exercise.jsonl"
            synthetic(path, args.demo)
            target, summary = analyze(path, progress=show, demo=True)
    else:
        target, summary = analyze(args.file, progress=show)
    if args.keep_runs:
        retain(RUNS, args.keep_runs)
    print(summary["run"] if storage.remote() else target, json.dumps(summary))
