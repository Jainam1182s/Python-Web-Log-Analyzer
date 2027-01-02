"""Optional web analytics for a single organization. All windows are half-open UTC."""
from collections import defaultdict
from datetime import datetime, timezone
import json
from statistics import median
import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ops_store import audit, get, put, verified


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scheduled: Literal["Off", "Failed sign-ins", "HTTP denials", "WAF matches", "Invalid tokens"] = "Off"
    frequency: int = Field(5, ge=5, le=20160)
    lookback: int = Field(15, ge=5, le=20160)
    minimum: int = Field(6, ge=1, le=50000)
    group: Literal["ip","account","asset"] = "ip"
    individual: bool = False
    suppress: int = Field(15, ge=0, le=20160)
    nrt: bool = False
    anomaly: Literal["Off","Flighting","Production"] = "Off"
    multiplier: int = Field(6, ge=2, le=20)
    sender: str = Field("",pattern=r"^([a-zA-Z0-9][a-zA-Z0-9_.-]{0,47})?$")
    severity: Literal["Informational","Low","Medium","High","Critical"] = "High"
    contains: str = Field("",max_length=80)
    fusion: bool = True

    @model_validator(mode="after")
    def check_window(self):
        if self.lookback < self.frequency:
            raise ValueError("Lookback must cover the frequency")
        return self


def stamp(t):
    return datetime.fromtimestamp(t,timezone.utc).isoformat(timespec="milliseconds")


def forward(body, cfg, actor):
    """Map a minimized external security alert envelope to signed evidence."""
    from events import normalize
    if not cfg.sender or cfg.sender != actor:
        raise PermissionError
    engine=body.get("engine","Microsoft")
    if engine not in ("Microsoft","Suricata","Snort","YARA","osquery","KQL","SPL","Sigma"):
        raise ValueError
    title = body["title"]
    if not isinstance(title,str) or not 1 <= len(title.strip()) <= 160 or not title.isprintable():
        raise ValueError
    levels = ["Informational","Low","Medium","High","Critical"]
    severity = body["severity"].title()
    event = normalize(json.dumps(dict(timestamp=body["createdDateTime"],source="app",action="error",
        event_id=body["id"],ip=body["ip"],account=body.get("account",""),asset=body.get("asset",""))),track_id=True)
    if not event["event_id"]:
        raise ValueError
    if levels.index(severity)<levels.index(cfg.severity) or cfg.contains.casefold() not in title.casefold():
        return None
    return dict(event,engine=engine,source="security",action="alert",title=title,severity=severity)


def incident(name, rows, reason, priority="High", group="ip"):
    stamps = [e["timestamp"] for e in rows]
    return dict(rule=name,priority=priority,group=group,entity=rows[0][group],origin=rows[0]["origin"],
                start=min(stamps),end=max(stamps),reason=reason,events=len(rows),
                evidence_ids=[r["id"] for r in rows[:5000]], truncated=len(rows)>5000)


def decoded(r):
    if not verified(r):
        raise ValueError("Evidence mismatch")
    return dict(json.loads(r["payload"]),id=r["id"],origin=r["origin"],received=r["received"])


def emit_groups(name, groups, individual, cap, group="ip"):
    batches = [[r] for rows in groups for r in rows] if individual else groups
    for i, rows in enumerate(batches):
        if i == cap-1 and len(batches)>cap:
            rest = [e for batch in batches[i:] for e in batch]
            item = incident(name+" / overflow",rest,f"{len(rest)} additional events across remaining groups.",
                            group=group)
            item.update(entity="Multiple",origin="Multiple")
            yield item
            break
        yield incident(name,rows,f"{len(rows)} matching events. Review the verified records.",group=group)


def scheduled(db, cfg, end):
    sql = """SELECT * FROM events WHERE stamp>=? AND stamp<? AND source=?
             ORDER BY stamp,id LIMIT 50001"""
    source = {"Failed sign-ins":"auth","HTTP denials":"access","WAF matches":"waf","Invalid tokens":"api"}[cfg.scheduled]
    groups = defaultdict(list)
    for i,r in enumerate(db.execute(sql,(stamp(end-cfg.lookback*60),stamp(end),source))):
        if i==50000:
            put(db,"context_overflow",int(time.time()))
            audit(db,"worker","Scheduled scan incomplete at 50000 rows. Shorten the lookback.")
            break
        e = decoded(r)
        if not e.get(cfg.group):
            continue
        if (source=="auth" and e["action"]!="failure" or source=="access" and e["status"] not in (401,403)
                or source=="api" and e["action"]!="invalid_token"):
            continue
        groups[e["origin"],e[cfg.group]].append(e)
    name = "Scheduled / "+cfg.scheduled
    selected = []
    for (origin,entity),rows in groups.items():
        if len(rows)<cfg.minimum:
            continue
        latest = db.execute("SELECT last,until_time FROM suppression WHERE rule=? AND origin=? AND entity=?",
                            (name+"/"+cfg.group,origin,entity)).fetchone()
        newest = max(e["id"] for e in rows)
        if latest and (latest["last"]>=newest or latest["until_time"]>end):
            continue
        db.execute("INSERT OR REPLACE INTO suppression VALUES(?,?,?,?,?)",
                   (name+"/"+cfg.group,origin,entity,newest,end+cfg.suppress*60))
        selected.append(rows)
        signal(db,rows[-1],"Scheduled match","Production",name)
    for item in emit_groups(name,selected,cfg.individual,150,cfg.group):
        item.update(threshold=cfg.minimum,lookback=cfg.lookback,window_end=stamp(end))
        yield item


def signal(db, e, kind, mode, explanation):
    db.execute("""INSERT OR IGNORE INTO signals(event,origin,ip,stamp,kind,mode,reason)
        VALUES(?,?,?,?,?,?,?)""",(e["id"],e["origin"],e["ip"],e["timestamp"],kind,mode,explanation))


def minute(db,cfg,end):
    # Ingestion clock, independent of event time and the core detector's cursor.
    hits, traffic = [],defaultdict(list)
    for r in db.execute("SELECT * FROM events WHERE received>=? AND received<? ORDER BY received,id",(end-60,end)):
        e = decoded(r)
        src,act = e["source"],e["action"]
        if cfg.anomaly!="Off" and src in ("access","api"):
            traffic[e["origin"],e["ip"]].append(e)
        if not cfg.nrt:
            continue
        lag = e["received"]-datetime.fromisoformat(e["timestamp"]).timestamp()
        if not -60 <= lag < 43200:
            continue
        if (src=="auth" and act=="success" and e.get("privileged") or
                src=="cloud" and act=="role_change" or
                src=="api" and act=="export" and e.get("criticality")=="critical"):
            hits.append(e)
            signal(db,e,"Sensitive action","Production",act)
    for item in emit_groups("NRT / Sensitive action",[hits] if hits else [],True,30):
        if item["events"]==1:
            item["reason"]="Privileged sign-in, role change or critical API export. Verify authorization."
        yield item
    for (origin,ip),rows in traffic.items():
        history = [r[0] for r in db.execute("""SELECT amount FROM traffic WHERE origin=? AND ip=?
            AND minute>=? AND minute<? ORDER BY minute DESC LIMIT 30""",(origin,ip,end-3600,end))]
        db.execute("INSERT OR REPLACE INTO traffic VALUES(?,?,?,?)",(origin,ip,end,len(rows)))
        if len(history)<5:
            continue
        center = median(history)
        mad = median(abs(x-center) for x in history)
        threshold = max(20,3*center,center+cfg.multiplier*mad)
        if len(rows)>threshold:
            first = min(rows,key=lambda e:e["timestamp"])
            signal(db,first,"Request spike",cfg.anomaly,
                   f"{len(rows)} requests vs median {center}, MAD {mad}, limit {threshold} over {len(history)} active minutes.")


def correlate(db,after):
    # A new signal can be either stage when deliveries arrive out of order.
    pairs = db.execute("""SELECT DISTINCT a.event,b.event,a.kind FROM signals a JOIN signals b
        ON a.origin=b.origin AND a.ip=b.ip AND a.stamp<b.stamp
        WHERE a.kind IN ('Request spike','Scheduled match') AND b.kind='Sensitive action'
        AND a.mode='Production' AND b.mode='Production'
        AND (a.id>? OR b.id>?) AND julianday(b.stamp)-julianday(a.stamp)<=30.0/1440+0.00000001
        ORDER BY b.event,a.event DESC""",(after,after))
    seen = set()
    for first,last,kind in pairs:
        if last in seen:
            continue
        rows = [decoded(r) for r in db.execute("SELECT * FROM events WHERE id IN (?,?) ORDER BY stamp",(first,last))]
        if len(rows)!=2:
            continue
        a,b = rows
        if a["origin"]!=b["origin"] or a["ip"]!=b["ip"] or not a["timestamp"]<b["timestamp"]:
            continue
        if any(a.get(k) and b.get(k) and a[k]!=b[k] for k in ("account","asset")):
            continue
        seen.add(last)
        yield incident("Fusion / Web activity to sensitive action",rows,
            kind+" followed by "+b["action"]+" within 30 minutes on the same feed and IP. Check shared IPs and authorization.",
            "Critical")


def run(db,now):
    cfg = Settings(**get(db,"analytics",{}))
    if not (cfg.nrt or cfg.anomaly!="Off" or cfg.scheduled!="Off"):
        return
    minute_end = now//60*60-120
    last = get(db,"analytics_minute",minute_end-60)
    if last>=minute_end:
        return
    before = db.execute("SELECT coalesce(max(id),0) FROM signals").fetchone()[0]
    # Bound work per tick and leave the remaining backlog for subsequent ticks.
    for end in range(last+60,min(minute_end,last+300)+1,60):
        if cfg.nrt or cfg.anomaly!="Off":
            yield from minute(db,cfg,end)
        due = end-180
        if cfg.scheduled!="Off" and due>=get(db,"scheduled_due",0):
            yield from scheduled(db,cfg,due)
            put(db,"scheduled_due",due+cfg.frequency*60)
        put(db,"analytics_minute",end)
    if cfg.fusion and cfg.nrt:
        yield from correlate(db,before)
    db.execute("DELETE FROM traffic WHERE minute<?",(min(minute_end,last+300)-3600,))
