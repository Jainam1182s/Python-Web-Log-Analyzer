"""Local file -> indexed run database -> strongest windows. No browser upload."""
import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import re
import sqlite3
import tempfile
from time import monotonic
from uuid import uuid4

from analyzer import RULES, strongest
from events import FIELDS, normalize, bounded_lines, MAX_LINE
from triage import ATTACK, DISTINCT, risk

DATA = Path(__file__).resolve().parent / "data"
INBOX, RUNS = DATA / "inbox", DATA / "runs"
BATCH = 5000
COLUMNS = FIELDS + ["event_id"]
RULE_MAP = {rule[0]: rule for rule in RULES}


def records(stream):
    """Drain an oversized physical line without materializing its entire contents."""
    for raw in bounded_lines(stream):
        if raw is None:
            yield None, "oversized"
            continue
        try:
            row = normalize(raw.decode("utf8"), track_id=True)
            row["url"].encode("utf8")
            yield row, ""
        except (ValueError, TypeError, KeyError, OverflowError, AttributeError, RecursionError):
            yield None, "invalid"


def ingest(db, path, progress, batch):
    total = path.stat().st_size
    db.executescript("""
        PRAGMA application_id=1464615244;
        CREATE TABLE rejects(line INTEGER PRIMARY KEY, reason TEXT);
        CREATE TABLE events(line INTEGER PRIMARY KEY, fingerprint BLOB, active INTEGER DEFAULT 1,
          timestamp TEXT, source TEXT, ip TEXT, account TEXT, session_id TEXT, action TEXT,
          method TEXT, url TEXT, status INTEGER, size INTEGER, protocol TEXT, event_id TEXT);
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
        with db:
            db.executemany(insert, pending)
            db.executemany("INSERT INTO rejects VALUES (?,?)", rejects)
        batches += 1
        pending.clear()
        rejects.clear()
        memory = 0
        rate = line / max(monotonic()-start, .001)
        progress(.65 * min(1, stream.tell()/max(total, 1)),
                 f"Reading · {line:,} lines · {rate:,.0f} lines/s · batch {batches}")

    with path.open("rb") as stream:
        for line, (row, error) in enumerate(records(stream), 1):
            if error:
                rejects.append((line, error))
                oversized += error == "oversized"
            else:
                values = tuple(row[key] for key in COLUMNS)
                content = json.dumps(values, separators=(",", ":")).encode()
                memory += len(content)
                pending.append((line, sha256(content).digest(), *values))
                valid += 1
            if len(pending)+len(rejects) >= batch or memory >= 8*1024**2:
                flush()
        if pending or rejects:
            flush()
        if stream.tell() != total:
            raise ValueError("File size changed. Use a closed snapshot.")
    return dict(lines=line, valid=valid, rejected=line-valid, oversized=oversized,
                batches=batches, bytes=total)


def index_events(db, dedup):
    db.execute("CREATE INDEX fingerprints ON events(fingerprint)")
    # Keep every row for traceability. The first line wins even across batches.
    db.execute("""UPDATE events AS e SET active=0 WHERE EXISTS
                  (SELECT 1 FROM events p WHERE p.fingerprint=e.fingerprint AND p.line<e.line)""")
    repeats = db.execute("SELECT changes()").fetchone()[0]
    if not dedup:
        db.execute("UPDATE events SET active=1 WHERE active=0")
    db.execute("DROP INDEX fingerprints")
    db.execute("CREATE INDEX types ON events(source,status,action)")
    db.execute("CREATE INDEX timeline ON events(timestamp,line)")
    for key in {r[3] for r in RULES}:
        db.execute(f"CREATE INDEX by_{key} ON events({key},timestamp,line) WHERE {key}<>''")
    return repeats


def predicate(rule):
    _, source, values, key, *_ = rule
    where = f"active=1 AND {key}<>''"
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
            db.execute("INSERT INTO findings VALUES (?,?,?)",
                       ({"High":0,"Medium":1,"Low":2}[priority], detail["risk"], json.dumps(detail)))


def evidence(db, item, offset=0, limit=100):
    rule = RULE_MAP[item["rule"]]
    where, params = predicate(rule)
    return db.execute(f"""SELECT line,{','.join(COLUMNS)} FROM events WHERE {where}
        AND {rule[3]}=? AND (timestamp,line)>=(?,?) AND (timestamp,line)<=(?,?)
        ORDER BY timestamp,line LIMIT ? OFFSET ?""",
        (*params, item["entity"], item["start"], item["first"], item["end"], item["last"],
         limit, offset)).fetchall()


def analyze(path, folder=None, *, minutes=5, thresholds=None, dedup=True, varied=True,
            progress=lambda fraction, text: None, batch=BATCH, demo=False):
    folder = folder or RUNS
    folder.mkdir(parents=True, exist_ok=True)
    start = monotonic()
    run = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f-") + uuid4().hex[:8]
    target = folder / (run + ".sqlite3")
    limits = {r[0]: (thresholds or {}).get(r[0], r[4]) for r in RULES}
    if not 1 <= minutes <= 60 or not all(1 <= v <= 100 for v in limits.values()):
        raise ValueError("Invalid detection settings")
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        partial = Path(tmp) / "working.sqlite3"
        with closing(sqlite3.connect(partial)) as db:
            db.execute("PRAGMA temp_store=FILE")
            stats = ingest(db, path, progress, batch)
            progress(.65, "Indexing events and identifying repeated records")
            repeats = index_events(db, dedup)
            for i, rule in enumerate(RULES):
                progress(.72 + .27*i/len(RULES), f"Rule {i+1}/{len(RULES)} · {rule[0]}")
                scan(db, rule, limits[rule[0]], timedelta(minutes=minutes), varied)
            db.execute("CREATE INDEX severity ON findings(rank,risk DESC)")
            stats.update(run=run, synthetic=demo, duplicates=repeats, excluded_duplicates=repeats if dedup else 0,
                         window_minutes=minutes, thresholds=limits, minimum_404_paths=2 if varied else 1,
                         deduplicate=dedup, findings=db.execute("SELECT count(*) FROM findings").fetchone()[0],
                         seconds=round(monotonic()-start, 2))
            db.execute("INSERT INTO summary VALUES (?)", (json.dumps(stats),))
            db.commit()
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
    print(target, json.dumps(summary))
