"""Tenant-local team console. Authentication is enforced on every data route."""
from hashlib import sha256
from threading import Lock
import json
import os
from pathlib import Path
import re
import time
import sqlite3
import shutil
import ops_access
import ops_analytics
import ops_reports
import ops_backup
from response_policy import targets, overdue

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, Response

from events import normalize
from ops_rules import HTTP_LIMITS, DEFAULT, LIMITS, NAMES, correlation_row, evaluate, validate
from ops_store import audit, database, get, ingest, put, search, matching

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
HERE = Path(__file__).parent / "web" / "console"
STATES = ["Open","Investigating","Escalated","Resolved","False positive"]


@app.middleware("http")
async def protect(request: Request, call_next):
    size=request.headers.get("content-length")
    if size and (not size.isascii() or not size.isdigit() or len(size)>10 or int(size)>524288):
        return Response(status_code=413)
    response = await call_next(request)
    response.headers.update({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
        "Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"})
    return response


principal = ops_access.static_user
COOKIE = "__Host-wla"
BROWSER = "X-WLA-Console"


def browser_request(request):
    if request.headers.get(BROWSER)!="1":
        raise HTTPException(403,"Console header required")
    origin=request.headers.get("origin")
    expected=os.getenv("WLA_PUBLIC_ORIGIN") or str(request.base_url).rstrip("/")
    if request.method!="GET" and not origin:
        raise HTTPException(403,"Origin required")
    if (request.headers.get("sec-fetch-site","same-origin")!="same-origin"
            or (origin and origin!=expected)):
        raise HTTPException(403,"Origin mismatch")
    if not expected.startswith("https://") and request.url.hostname not in ("localhost","127.0.0.1","::1"):
        raise HTTPException(403,"HTTPS required")


def credential(request):
    header=request.headers.get("authorization")
    if header is not None:
        return header[7:] if header.startswith("Bearer ") else ""
    session=request.cookies.get(COOKIE,"")
    if session:
        browser_request(request)
    return session if session.startswith("session.") else ""


# Bound requests independently per authenticated identity and process.
_usage = {}
_usage_lock = Lock()


def budget(user):
    maximum = int(os.getenv("WLA_REQUESTS_PER_MINUTE","600"))
    if maximum <= 0:
        if os.getenv("WLA_SESSION_ONLY")=="1":
            maximum=600
        else:
            return
    minute = int(time.monotonic()//60)
    with _usage_lock:
        if _usage.get("minute") != minute:
            _usage.clear()
            _usage["minute"] = minute
        name = tuple(user)
        if (name not in _usage and len(_usage)>=10000) or _usage.get(name,0) >= maximum:
            raise HTTPException(429,"Request budget exhausted",headers={"Retry-After":"60"})
        _usage[name] = _usage.get(name,0)+1


def allow(*roles, mobile=False):
    def guard(request: Request):
        token = credential(request)
        user = ops_access.principal(token,refresh=request.headers.get("X-WLA-Poll")!="1")
        if mobile and token.startswith("person."):
            budget(("viewer-auth",request.client.host if request.client else "local"))
            user=ops_access.viewer(token)
        if not user or user[0] not in roles or not re.fullmatch(r"[\w.-]{1,48}",user[1]):
            budget(("denied",request.client.host if request.client else "local"))
            raise HTTPException(403,"Access denied")
        if request.url.path!="/identity/logout":
            budget(user)
        return user
    return Depends(guard)


read = allow("admin","analyst","viewer","auditor")
write = allow("admin","analyst")
admin = allow("admin")


@app.get("/")
def index():
    return FileResponse(HERE/"console.html")


@app.get("/health")
def health():
    with database() as db:
        ok = time.time()-get(db,"heartbeat",0)<120 and not get(db,"error")
        return Response(status_code=204 if ok else 503)


@app.get("/identity/config")
def identity_config():
    return ops_access.oidc()


@app.post("/identity/login")
def sign_in(body:dict,request:Request):
    browser = BROWSER in request.headers or "sec-fetch-site" in request.headers or "origin" in request.headers
    if browser:
        browser_request(request)
    session=ops_access.login(body,request.client.host if request.client else "local")
    if not browser:
        return session
    from fastapi.responses import JSONResponse
    response=JSONResponse({"expires":session["expires"]})
    response.set_cookie(COOKIE,session["token"],httponly=True,secure=True,samesite="strict",path="/")
    return response


@app.post("/identity/logout")
def sign_out(request:Request,response:Response,user=allow(*ops_access.HUMANS)):
    with ops_access.registry() as db:
        db.execute("DELETE FROM sessions WHERE digest=?",(ops_access.digest(credential(request)),))
        ops_access.log(db,user[1],"Signed out")
    response.delete_cookie(COOKIE,path="/",secure=True,httponly=True,samesite="strict")
    return {"ok":True}


@app.get("/identity/directory")
def directory(user=admin):
    return ops_access.directory()


@app.post("/identity/manage")
def manage(body:dict,user=admin):
    return ops_access.manage(body,user[1])


@app.post("/identity/revoke")
def revoke(body:dict,user=admin):
    with ops_access.registry() as db:
        removed=db.execute("DELETE FROM sessions WHERE handle=?",(str(body.get("handle","")),)).rowcount
        if not removed:
            raise HTTPException(404,"Session no longer active")
        ops_access.log(db,user[1],"Revoked session "+body["handle"])
    return {"ok":True}


@app.get("/summary")
def summary(user=allow(*ops_access.HUMANS,mobile=True)):
    with database() as db:
        result = dict(role=user[0],actor=user[1],worker=get(db,"heartbeat",0),error=get(db,"error",""),
            gap=get(db,"source_gap",0),overflow=get(db,"context_overflow",0),pending=db.execute("SELECT count(*) FROM events WHERE id>?",(get(db,"cursor",0),)).fetchone()[0],
            notifications=db.execute("SELECT count(*) FROM outbox").fetchone()[0],
            counts=dict(db.execute("SELECT status,count(*) FROM alerts GROUP BY status")),
            reports=[dict(r) for r in db.execute("SELECT * FROM reports ORDER BY created DESC LIMIT 30")])
        oldest = db.execute("SELECT received FROM events WHERE id>? ORDER BY id LIMIT 1",
                            (get(db,"cursor",0),)).fetchone()
        result["wait_seconds"] = max(0,int(time.time())-oldest[0]) if oldest else 0
        limits = targets()
        now = int(time.time())
        result["review_minutes"] = limits
        result["overdue"] = sum(db.execute(
            "SELECT count(*) FROM alerts WHERE status='Open' AND priority=? AND created<=?",
            (level, now-minutes*60)).fetchone()[0] for level, minutes in limits.items())
        result["cloud_skips"] = get(db,"cloud_skips",0)
        result["rejected_batches"] = get(db,"rejected_batches",0)
        if user[0]=="executive":
            result["error"]=bool(result["error"])
        if user[0]=="auditor":
            result["audit"]=[dict(r) for r in db.execute("SELECT at,actor,action FROM audit ORDER BY id DESC LIMIT 50")]
        if user[0]=="admin":
            path = db.execute("PRAGMA database_list").fetchone()[2]
            result["automatic_backup"]=get(db,"automatic_backup",{})
            result["free_mb"] = shutil.disk_usage(Path(path).parent).free//1048576
            result["inputs"] = {r[0][11:]:int(r[1]) for r in db.execute(
                "SELECT k,v FROM state WHERE k GLOB 'last_input/*' ORDER BY CAST(v AS INTEGER) LIMIT 20")}
            quiet = int(os.getenv("WLA_QUIET_MINUTES", "30"))
            if not 1 <= quiet <= 10080:
                raise ValueError("WLA_QUIET_MINUTES must be 1 to 10080")
            result["quiet_minutes"] = quiet
            result["quiet_count"] = db.execute(
                "SELECT count(*) FROM state WHERE k GLOB 'last_input/*' AND CAST(v AS INTEGER)<=?",
                (int(time.time())-quiet*60,)).fetchone()[0]
            result["analytics"]=ops_analytics.Settings(**get(db,"analytics",{})).model_dump()
            result["last_scan"]=get(db,"analytics_minute")
            result.update(policy=get(db,"policy",DEFAULT),names=NAMES+list(HTTP_LIMITS),limits=LIMITS | HTTP_LIMITS,
                          audit=[dict(r) for r in db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 50")])
        return result


@app.get("/backups")
def backups(user=admin):
    try:
        return ops_backup.catalog()
    except (OSError, ValueError, RuntimeError):
        raise HTTPException(503, "Backup storage unavailable.") from None


def journal_copy(user, source=None):
    if not ops_backup.busy.acquire(blocking=False):
        raise HTTPException(409, "Another backup or recovery is in progress.")
    action = "Recovery" if source is not None else "Backup"
    try:
        with database() as db:
            audit(db, user[1], action+" requested"+(" / "+source if source else ""))
        try:
            result = ops_backup.create(source)
        except ops_backup.StorageFull:
            with database() as db:
                audit(db, user[1], action+" refused / disk space")
            raise HTTPException(507, "Insufficient free space for a verified copy.") from None
        except (OSError, KeyError, ValueError, RuntimeError, sqlite3.Error):
            with database() as db:
                audit(db, user[1], action+" failed")
            raise HTTPException(409, action+" failed. Check storage, integrity and the evidence key.") from None
        with database() as db:
            audit(db, user[1], action+" verified / "+result["id"]+(" from "+source if source else ""))
        return result
    finally:
        ops_backup.busy.release()


@app.post("/backups")
def create_backup(user=admin):
    return journal_copy(user)


@app.post("/backups/{identifier}/restore")
def restore_backup(identifier:str, user=admin):
    if not ops_backup.IDENTIFIER.fullmatch(identifier):
        raise HTTPException(404, "Unknown backup")
    return journal_copy(user, identifier)


@app.get("/alerts")
def alerts(before: int=2**63-1, status: str="", priority: str="", late: bool=False, user=read):
    limits = targets()
    now = int(time.time())
    if not 0 < before < 2**63 or (priority and priority not in limits) or (status and status not in STATES):
        raise HTTPException(422, "Invalid queue filter")
    with database() as db:
        sql = ("SELECT alerts.*,coalesce((SELECT max(id) FROM reviews WHERE alert=alerts.id),0) "
               "AS revision FROM alerts WHERE id<?")
        if user[0] in ("viewer","auditor"):
            sql = "SELECT id,created,rule,priority,status,owner FROM alerts WHERE id<?"
        args = [before]
        if status:
            sql+=" AND status=?"
            args.append(status)
        if priority:
            sql+=" AND priority=?"
            args.append(priority)
        if late:
            clause, values = overdue(now, limits)
            sql+=" AND "+clause
            args.extend(values)
        rows = [dict(r) for r in db.execute(sql+" ORDER BY id DESC LIMIT 50",args)]
        for row in rows:
            if row["status"] == "Open" and row["priority"] in limits:
                row["due"] = row["created"] + limits[row["priority"]]*60
                row["late"] = row["due"] <= now
        return rows


@app.post("/incident/{number}")
def update(number:int, body:dict, user=write):
    state,owner,note = [body.get(k) for k in ("status","owner","note")]
    if not 0 < number < 2**63 or ("revision" in body and type(body["revision"]) is not int):
        raise HTTPException(422, "Invalid review")
    if state not in STATES or not isinstance(owner,str) or not re.fullmatch(r"[\w.-]{0,48}",owner) or not isinstance(note,str) or len(note)>1000:
        raise HTTPException(422,"Invalid incident")
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        revision = db.execute("SELECT coalesce(max(id),0) FROM reviews WHERE alert=?", (number,)).fetchone()[0]
        if body.get("revision", revision) != revision:
            raise HTTPException(409, "A colleague changed this incident. Copy your notes and refresh before saving.")
        if not db.execute("UPDATE alerts SET status=?,owner=?,note=? WHERE id=?",
                          (state,owner,note,number)).rowcount:
            raise HTTPException(404)
        review=db.execute("INSERT INTO reviews(alert,at,actor,status,owner) VALUES (?,?,?,?,?)",
                   (number, int(time.time()), user[1], state, owner))
        audit(db,user[1],f"#{number} {state} assigned to {owner}")
    return {"saved":True,"revision":review.lastrowid}


def verified_context(number, revision=None):
    if not 0 < number < 2**63:
        raise HTTPException(404, "Unknown incident")
    with database() as db:
        db.execute("BEGIN")
        case = db.execute("SELECT * FROM alerts WHERE id=?", (number,)).fetchone()
        if not case:
            raise HTTPException(404,"Incident not found")
        history = [dict(r) for r in db.execute(
            "SELECT id,at,actor,status,owner FROM reviews WHERE alert=? ORDER BY id DESC LIMIT 25", (number,))]
        if revision is not None and revision != (history[0]["id"] if history else 0):
            raise HTTPException(409, "Review changed. Refresh the incident before exporting.")
        try:
            context = ops_reports.evidence(db,case)
        except (ValueError, KeyError, TypeError, OverflowError, sqlite3.OperationalError):
            raise HTTPException(409,"Cannot verify evidence. Review journal integrity.") from None
    count = len(context[0])
    if not count:
        raise HTTPException(409,"No retained evidence for this incident.")
    if count > ops_reports.LIMIT:
        raise HTTPException(409,"More than 5,000 related events. Use evidence search to narrow the review.")
    return case, context, history


@app.get("/incident/{number}/timeline")
def timeline(number:int, user=write):
    case, (rows, start, end), history = verified_context(number)
    with database() as db:
        audit(db,user[1],f"Reviewed verified timeline #{number}")
    return dict(events=rows[:50], total=len(rows), assessment=ops_reports.assess(case), start=start, end=end, reviews=history)


@app.get("/incident/{number}/report/{kind}")
def export_incident(number:int, kind:str, revision:int | None=None, user=write):
    if kind not in ("pdf","csv"):
        raise HTTPException(404,"Unknown report")
    case, context, _ = verified_context(number, revision)
    count = len(context[0])
    data = ops_reports.render(case,context,kind)
    with database() as db:
        audit(db,user[1],f"Exported #{number} {kind.upper()} / {count} records / SHA-256 {sha256(data).hexdigest()}")
    return Response(data,media_type="application/pdf" if kind=="pdf" else "text/csv",
                    headers={"Content-Disposition":f'attachment; filename="incident-{number}.{kind}"'})


@app.get("/evidence")
def evidence(field:str,value:str="",before:int=2**63-1,user=write):
    with database() as db:
        try:
            rows = list(search(db,field,value,before))
        except ValueError:
            raise HTTPException(422,"Invalid search")
        audit(db,user[1],"Reviewed evidence by "+field)
        return rows


@app.post("/evidence")
def filtered(filters:dict[str,str], before:int=2**63-1, user=write):
    with database() as db:
        try:
            rows = list(matching(db,filters,before))
        except (ValueError,OverflowError):
            raise HTTPException(422,"Check filters and UTC dates") from None
        audit(db,user[1],"Reviewed evidence by "+(", ".join(sorted(k for k,v in filters.items() if v)) or "all"))
        return rows


@app.post("/analytics")
def analytics(body:ops_analytics.Settings,user=admin):
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        cfg=body.model_dump()
        old=ops_analytics.Settings(**get(db,"analytics",{}))
        if old!=body:
            if (old.scheduled,old.group,old.minimum,old.lookback,old.frequency,old.suppress)!=(
                    body.scheduled,body.group,body.minimum,body.lookback,body.frequency,body.suppress):
                db.execute("DELETE FROM suppression")
                put(db,"scheduled_due",0)
            if not (old.nrt or old.anomaly!="Off" or old.scheduled!="Off"):
                put(db,"analytics_minute",int(time.time())//60*60-180)
            put(db,"analytics",cfg)
            audit(db,user[1],"Updated web analytics "+sha256(json.dumps(cfg).encode()).hexdigest()[:16])
    return cfg


@app.get("/analytics/signals")
def anomalies(user=write):
    with database() as db:
        return [dict(r) for r in db.execute("""SELECT stamp,origin,ip,reason,mode,event FROM signals
            WHERE kind='Request spike' ORDER BY id DESC LIMIT 50""")]


@app.post("/ingest/security")
def security_alert(body:dict,user=allow("agent")):
    from operations import publish
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        settings=ops_analytics.Settings(**get(db,"analytics",{}))
        try:
            event=ops_analytics.forward(body,settings,user[1])
        except PermissionError:
            raise HTTPException(403,"Collector not approved") from None
        except (KeyError,TypeError,ValueError,AttributeError,OverflowError):
            raise HTTPException(422,"Check alert ID, title, severity, timestamp and IP") from None
        if event is None:
            return {"filtered":True}
        origin="security/"+user[1]
        if event["engine"]!="Microsoft":
            origin+="/"+event["engine"]
        if not ingest(db,origin,[(event["event_id"],event)]):
            return {"duplicate":True}
        row=db.execute("SELECT * FROM events WHERE ref=?",(origin+":"+event["event_id"],)).fetchone()
        detail=ops_analytics.incident(event["engine"]+" / Forwarded web alert",[ops_analytics.decoded(row)],
                                     event["title"],"Low" if event["severity"]=="Informational" else event["severity"])
        detail.update(severity=event["severity"],external_id=event["event_id"])
        publish(db,detail,json.dumps([origin,event["event_id"]]),int(time.time()))
        return {"accepted":1}


@app.post("/policy")
def policy(body:dict, preview:bool=True,user=admin):
    try:
        validate(body)
    except Exception:
        raise HTTPException(422,"Check limits, indicators or Sigma selection") from None
    with database() as db:
        if preview:
            rows = list(search(db,"ip",""))
            rows = [r for r in rows if r["event"]["source"]!="security"]
            if not rows or not all(r["valid"] for r in rows):
                raise HTTPException(409,"Need verified evidence to preview")
            events = [correlation_row(r["event"], r["origin"], r["id"]) for r in rows]
            return evaluate(events, body)
        put(db,"policy",body)
        audit(db,user[1],"Changed policy "+sha256(json.dumps(body,sort_keys=True).encode()).hexdigest()[:16])
        return {"saved":True}


def reject_batch():
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        put(db,"rejected_batches",get(db,"rejected_batches",0)+1)


def receive(data,actor):
    try:
        records = json.loads(data)
        if not isinstance(records,list) or not 1<=len(records)<=100:
            raise ValueError()
        rows = [normalize(json.dumps(r),track_id=True) for r in records]
        if any(not r["event_id"] for r in rows):
            raise ValueError()
    except Exception:
        reject_batch()
        raise HTTPException(422,"Expected 1-100 events with stable event_id") from None
    with database() as db:
        n = ingest(db,"agent/"+actor,[(r["event_id"],r) for r in rows])
        return {"accepted":n,"duplicates":len(rows)-n}


@app.post("/ingest")
async def intake(request: Request, user=allow("agent")):
    data = bytearray()
    async for chunk in request.stream():
        if len(data)+len(chunk)>524288:
            await run_in_threadpool(reject_batch)
            raise HTTPException(413)
        data.extend(chunk)
    return await run_in_threadpool(receive,data,user[1])


@app.get("/{asset}")
def static(asset:str):
    if asset not in {"console.js","console.css","worker.js","app.webmanifest","shield.svg"}:
        raise HTTPException(404)
    return FileResponse(HERE/asset,media_type="application/javascript" if asset.endswith(".js") else None)
