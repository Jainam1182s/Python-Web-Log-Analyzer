"""In-memory exports for the authenticated team console."""
import csv
from datetime import datetime, timedelta, timezone
from io import BytesIO, StringIO
import json
from textwrap import wrap

from reportlab.lib.colors import HexColor
from reportlab.pdfgen.canvas import Canvas

from ops_store import verified

LIMIT = 5000
FIELDS = ("ip", "account", "session_id", "url", "device", "asset", "resource")


def utc(value):
    return datetime.fromisoformat(value).astimezone(timezone.utc)


def evidence(db, case):
    """Reconstruct nearby same-entity context from the retained journal."""
    detail = json.loads(case["detail"])
    end = utc(detail["end"])
    start = utc(detail.get("start") or detail["end"])
    group = detail.get("group")
    rule = case["rule"]
    if rule == "Sign-in then sensitive operation":
        group = "account"
        start = end - timedelta(minutes=5)
    elif rule.startswith("Sigma / "):
        group = "ip"
    elif rule.startswith("Volume spike / "):
        group = rule.split(" / ")[1]
        start = end.replace(second=0, microsecond=0)
    watch = rule == "Watchlist match"
    if not watch and group not in FIELDS:
        raise ValueError("Unsupported entity")
    lo = (start - timedelta(minutes=5)).isoformat(timespec="milliseconds")
    hi = (end + timedelta(minutes=5)).isoformat(timespec="milliseconds")
    entity = case["entity"]
    sql = "SELECT * FROM events WHERE stamp BETWEEN ? AND ?"
    args = [lo, hi]
    if detail.get("evidence_ids"):
        sql = "SELECT * FROM events WHERE id IN (SELECT value FROM json_each(?))"
        args = [json.dumps(detail["evidence_ids"])]
        lo,hi = detail["start"],detail["end"]
    elif watch:
        sql += " AND (ip=? OR lower(rtrim(json_extract(payload,'$.resource'),'.'))=?)"
        args.extend([entity, entity])
    elif group in ("ip", "account", "device"):
        sql += " AND " + group + "=?"
        args.append(entity)
    else:
        sql += " AND json_extract(payload,?)=?"
        args.extend(["$." + group, entity])
    rows = []
    for r in db.execute(sql + " ORDER BY stamp,id LIMIT ?", [*args, LIMIT+1]):
        if not verified(r):
            raise ValueError("Integrity mismatch")
        e = json.loads(r["payload"])
        rows.append(dict(journal_id=r["id"], origin=r["origin"], timestamp=r["stamp"],
                         source=r["source"], ip=r["ip"], account=r["account"],
                         **{k:e.get(k,"") for k in ("session_id","device","asset","action",
                                                   "resource","method","url","status","records")}))
    if detail.get("evidence_ids") and len(rows)!=len(detail["evidence_ids"]):
        raise ValueError("Some linked evidence has expired")
    return rows, lo, hi


def cell(value):
    if isinstance(value, str) and value.lstrip().lstrip("\ufeff").lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def assess(case):
    detail=json.loads(case["detail"])
    if detail.get("linked_rules"):
        return "Same evidence matched multiple rules. Count once and verify client retries."
    if detail.get("truncated"):
        return "Partial evidence. Check the original feed before deciding."
    if detail.get("evidence_ids"):
        return "Directly linked records. Verify authorization before escalating."
    return "Related context only. Check the time window and identity before escalating."


def spreadsheet(case, rows, lo, hi, generated):
    buf = StringIO(newline="")
    meta = dict(incident_id=case["id"], rule=case["rule"], priority=case["priority"],
                entity=case["entity"], review_status=case["status"], owner=case["owner"],
                notes=case["note"], assessment=assess(case), generated_utc=generated, context_from=lo, context_through=hi)
    writer = csv.writer(buf, quoting=csv.QUOTE_ALL)
    writer.writerow([*meta, *rows[0]])
    for row in rows:
        writer.writerow([cell(v) for v in (*meta.values(), *row.values())])
    return buf.getvalue().encode("utf-8-sig")


def summary(case, rows, lo, hi, generated):
    buf = BytesIO()
    doc = Canvas(buf, pagesize=(612,792))
    doc.setTitle(f"Web Log Analyzer | Incident {case['id']}")
    ink, accent = "#152B43", "#006659"

    def bar(top, height, color):
        doc.setFillColor(HexColor(color))
        doc.rect(36,792-top-height,540,height,stroke=0,fill=1)

    def text(x,y,value,size=10,color=ink,bold=False,width=540):
        # Plain text only. Escape unsupported characters instead of changing identifiers silently.
        line = " ".join(str(value).split()).encode("ascii","backslashreplace").decode()
        font = "Helvetica-Bold" if bold else "Helvetica"
        if doc.stringWidth(line,font,size)>width:
            left, right = 0, len(line)
            while left+1 < right:
                middle = (left+right)//2
                if doc.stringWidth(line[:middle]+"...",font,size) <= width:
                    left = middle
                else:
                    right = middle
            line = line[:left]+"..."
        doc.setFillColor(HexColor(color))
        doc.setFont(font,size)
        doc.drawString(x,792-y,line)

    def block(y,title,value,lines):
        text(36,y,title,12,accent,True)
        parts = wrap(" ".join(str(value).split()),87) or ["None"]
        for i,line in enumerate(parts[:lines]):
            if i==lines-1 and len(parts)>lines:
                line += "..."
            text(36,y+17+i*14,line)

    f = json.loads(case["detail"])
    text(36,39,f"WEB LOG ANALYZER    /    INCIDENT #{case['id']}",11,accent,True)
    text(36,75,case["rule"],21,ink,True)
    text(36,99,f"{case['priority']}   /   {case['status']}   /   Owner   {case['owner'] or 'Unassigned'}",11,accent,True)
    text(36,119,"Entity   "+case["entity"])
    text(36,136,"Alert end   "+f["end"]+"     /     Generated   "+generated,9)
    block(164,"Detection rationale",f.get("reason") or f.get("next_check") or case["rule"],3)
    block(237,"Saved review",case["note"] or "No notes saved",6)
    text(36,355,f"Verified context    /    {len(rows)} retained records",12,accent,True)
    text(36,374,lo+"   to   "+hi+"    /    UTC",9)
    bar(386,23,ink)
    columns = [(42,45),(92,113),(210,72),(287,113),(405,164)]
    for (x,w),name in zip(columns,("ID","UTC","SOURCE","IP ADDRESS","ACTIVITY")):
        text(x,401,name,9,"#FFFFFF",True,w)
    sample = rows if len(rows)<=12 else rows[:6]+rows[-6:]
    for i,r in enumerate(sample):
        y = 409+i*20
        if i%2==0:
            bar(y,20,"#EDF5F5")
        activity = " ".join(str(v) for v in (r["method"] or r["action"], r["status"], r["resource"] or r["url"]) if v)
        for (x,w),v in zip(columns,(r["journal_id"],r["timestamp"][:19].replace("T"," "),r["source"],r["ip"],activity)):
            text(x,y+14,v,9,ink,False,w)
    text(36,675,"First and last six shown." if len(rows)>12 else "All available rows shown.",10,accent,True)
    text(36,695,assess(case))
    text(36,712,"Summary fields may be shortened. Use CSV for full saved notes, timestamps and retained context.")
    bar(732,1,accent)
    text(36,753,"PRIVATE    /    Analyst review    /    Store exports securely",9,accent,True)
    doc.save()
    return buf.getvalue()


def render(case, context, kind):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return (summary if kind=="pdf" else spreadsheet)(case,*context,now)
