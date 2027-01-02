"""Background operations worker and offline recovery tools."""
import argparse
import ops_analytics
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import time

from ops_store import ROOT, audit, database, get, pull, put, snapshot, verified
from ops_rules import DEFAULT, correlation_row, evaluate

CHANNELS = ("SLACK","TEAMS","WEBHOOK","SMTP")


def publish(db,f,signature,now):
    result = db.execute("""INSERT INTO alerts(fingerprint,created,rule,priority,entity,detail)
        VALUES (?,?,?,?,?,?) ON CONFLICT(fingerprint) DO NOTHING""",
        (signature,now,f["rule"],f["priority"],f["entity"],json.dumps(f)))
    if result.rowcount and f["priority"] in ("High","Critical"):
        for ch in CHANNELS:
            if os.getenv("WLA_"+ch):
                db.execute("INSERT INTO outbox(alert,channel) VALUES(?,?)",(result.lastrowid,ch))


def process(db):
    cursor = get(db,"cursor",0)
    batch = db.execute("SELECT * FROM events WHERE id>? ORDER BY id LIMIT 1000",(cursor,)).fetchall()
    if not batch:
        return False
    end_id = batch[-1]["id"]
    config = get(db,"policy",DEFAULT)
    now = int(time.time())
    groups = {}
    for row in batch:
        if row["source"]=="security":
            continue
        stamp = datetime.fromisoformat(row["stamp"])
        bucket = stamp.replace(minute=stamp.minute//5*5,second=0,microsecond=0)
        groups.setdefault(bucket.isoformat()[:16],[]).append(row)
    for minute,new in groups.items():
        base = datetime.fromisoformat(minute).replace(tzinfo=timezone.utc)
        lower,upper = [(base+timedelta(minutes=n)).isoformat(timespec="milliseconds") for n in (-30,15)]
        context = db.execute("SELECT * FROM events WHERE source!='security' AND stamp>=? AND stamp<? AND id<=? ORDER BY stamp DESC LIMIT 10001",
                             (lower,upper,end_id)).fetchall()
        if len(context)>10000:
            put(db,"context_overflow",now)
        records = {r["id"]:r for r in context[:10000]+new}
        if not all(verified(r) for r in records.values()):
            raise ValueError("Evidence mismatch")
        events = [correlation_row(json.loads(r["payload"]), r["origin"], r["id"])
                  for r in records.values()]
        for f in evaluate(events, config, base-timedelta(minutes=5)):
            # Earlier records are context. Two successive five-minute stages can follow a late event.
            if f["end"][:16]<minute:
                continue
            signature = json.dumps([f["rule"],f["entity"],f["end"][:16]])
            if "asset" in f and "origin" in f:
                signature=json.dumps([signature,f["origin"],f["asset"]])
            publish(db,f,signature,now)
    put(db,"cursor",end_id)
    return len(batch)==1000


def maintain(db,now):
    day = now.replace(hour=0,minute=0,second=0,microsecond=0)
    if get(db,"maintenance")==day.isoformat():
        return
    week = day-timedelta(days=day.weekday())
    month = day.replace(day=1)
    for label,start,end in [("day",day-timedelta(days=1),day),("week",week-timedelta(days=7),week),
                            ("month",(month-timedelta(days=1)).replace(day=1),month)]:
        counts = dict(db.execute("SELECT priority,count(*) FROM alerts WHERE created>=? AND created<? GROUP BY priority",
                                 (start.timestamp(),end.timestamp())))
        db.execute("INSERT OR IGNORE INTO reports VALUES(?,?,?)",
                   (label+" "+start.date().isoformat(),int(now.timestamp()),json.dumps(counts)))
    days = int(os.getenv("WLA_KEEP_DAYS","90"))
    if days<1:
        raise ValueError("Invalid retention")
    cutoff = int(now.timestamp())-86400*days
    db.execute("DELETE FROM events WHERE received<? AND id<=?",(cutoff,get(db,"cursor",0)))
    db.execute("DELETE FROM signals WHERE event NOT IN (SELECT id FROM events)")
    db.execute("DELETE FROM suppression WHERE until_time<?",(cutoff,))
    db.execute("DELETE FROM traffic WHERE minute<?",(int(now.timestamp())-3600,))
    db.execute("DELETE FROM alerts WHERE created<? AND status IN ('Resolved','False positive') AND id NOT IN (SELECT alert FROM outbox)",(cutoff,))
    db.execute("DELETE FROM reviews WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE alerts.id=reviews.alert)")
    db.execute("DELETE FROM reports WHERE created<?",(cutoff,))
    db.execute("DELETE FROM audit WHERE at<?",(cutoff,))
    audit(db,"worker","Retention applied: "+str(days)+" days")
    put(db,"maintenance",day.isoformat())


def deliver(channel,number):
    import httpx
    import ssl
    import smtplib
    from email.message import EmailMessage
    endpoint = os.environ["WLA_"+channel]
    text = f"Web Log Analyzer | High priority incident #{number}. Review the private console."
    if channel=="SMTP":
        msg = EmailMessage()
        msg["Subject"] = "Security review required"
        msg["From"],msg["To"] = os.environ["WLA_FROM"],os.environ["WLA_TO"]
        msg.set_content(text)
        with smtplib.SMTP_SSL(endpoint,465,context=ssl.create_default_context(),timeout=8) as server:
            server.login(os.environ["WLA_USER"],os.environ["WLA_PASSWORD"])
            server.send_message(msg)
    else:
        if not endpoint.startswith("https://"):
            raise ValueError("HTTPS required")
        payload = {"text":text}
        if channel=="TEAMS":
            payload = {"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive",
                       "content":{"type":"AdaptiveCard","version":"1.2","body":[{"type":"TextBlock","text":text}]}}]}
        httpx.post(endpoint,json=payload,timeout=8,follow_redirects=False).raise_for_status()


def notify(db):
    for item in db.execute("SELECT * FROM outbox WHERE due<=? ORDER BY due LIMIT 5",(time.time(),)).fetchall():
        args = (item["alert"],item["channel"])
        try:
            deliver(item["channel"],item["alert"])
        except Exception:
            db.execute("UPDATE outbox SET attempt=attempt+1,due=? WHERE alert=? AND channel=?",
                       (int(time.time())+min(3600,30*2**min(item["attempt"],7)),*args))
        else:
            db.execute("DELETE FROM outbox WHERE alert=? AND channel=?",args)
        db.commit()


def tick(db):
    db.execute("BEGIN IMMEDIATE")
    more = False
    if os.getenv("WLA_IMPORT_LOCAL","0")=="1":
        for table in ("live_events","site_batches"):
            more |= pull(db,table)
    db.commit()
    more |= process(db)
    now = int(time.time())
    for f in ops_analytics.run(db,now):
        signature = json.dumps([f["rule"],f["origin"],f["entity"],f["evidence_ids"][-1],f["end"]])
        publish(db,f,signature,now)
    maintain(db,datetime.now(timezone.utc))
    put(db,"heartbeat",int(time.time()))
    put(db,"error","")
    db.commit()
    notify(db)
    return more


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("command",choices=["run","once","backup","restore","check"])
    cli.add_argument("path",nargs="?",type=Path)
    args = cli.parse_args()
    live = ROOT/"journal.db"
    if args.command in ("backup","restore"):
        if not args.path:
            cli.error("Supply snapshot path")
        snapshot(*((live,args.path) if args.command=="backup" else (args.path,live)))
        return
    if args.command=="check":
        with database() as db:
            if time.time()-get(db,"heartbeat",0)>120 or get(db,"error"):
                raise SystemExit(1)
        return
    from ops_store import sign
    sign("startup")
    if args.command=="run":
        import threading
        import ops_backup
        hours=int(os.getenv("WLA_BACKUP_HOURS","24"))
        if not 0<=hours<=8760:
            cli.error("WLA_BACKUP_HOURS must be 0 to 8760")
        if hours:
            with database():
                pass
            threading.Thread(target=ops_backup.run_schedule,args=(hours,),daemon=True).start()
    with database() as db:
        while True:
            try:
                more = tick(db)
            except Exception as exc:
                db.rollback()
                put(db,"error",type(exc).__name__)
                db.commit()
                if args.command=="once":
                    raise
                more = False
            if args.command=="once":
                break
            if not more:
                time.sleep(5)


if __name__=="__main__":
    main()
