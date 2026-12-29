"""Standalone summary service. Never mount the private dashboard or its receiver here."""
import asyncio
from base64 import urlsafe_b64decode
from contextlib import asynccontextmanager, contextmanager
from functools import lru_cache
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
from threading import Lock
import time
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
import jwt
import psycopg
from pydantic import ValidationError

from summaries import Summary, RULE_NAMES

ROOT = Path(__file__).parent / "web" / "portal"
LOG = logging.getLogger("soc.portal")
buckets = {}
mutex = Lock()


def env(name):
    value = os.environ["PORTAL_"+name].strip()
    if not value:
        raise RuntimeError("Missing portal configuration")
    return value


def endpoint(name):
    value = env(name)
    url = urlsplit(value)
    if (url.scheme != "https" or not url.hostname or url.username or url.fragment
            or url.query or not re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[0-9]+)?(?:/[\w./~-]*)?", value)):
        raise RuntimeError("Check provider URL")
    return value


@lru_cache
def keys():
    return jwt.PyJWKClient(endpoint("JWKS"), timeout=5)


@lru_cache
def master():
    key = urlsafe_b64decode(env("KEY"))
    if len(key) != 32:
        raise RuntimeError("Use a 32-byte key")
    return key


def limit(subject, maximum):
    window = int(time.monotonic()//60)
    with mutex:
        if buckets.get("window") != window:
            buckets.clear()
            buckets["window"] = window
        if len(buckets) > 10000 or buckets.get(subject, 0) >= maximum:
            raise HTTPException(429, "Try later")
        buckets[subject] = buckets.get(subject, 0)+1


def identity(token, admin=False):
    if re.fullmatch(r"[a-f0-9]{32}\.[a-f0-9]{32}\.[A-Za-z0-9_-]{43}", token):
        raise HTTPException(401, "User authentication required")
    try:
        key = keys().get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["RS256"], issuer=endpoint("ISSUER"),
                            audience=env("AUDIENCE"), options={"require":[
                                "sub","exp","iat","iss","aud","org_id","soc_role","acr","azp"]})
        if (claims["azp"] != env("CLIENT") or claims["acr"] != env("MFA_ACR")
                or claims["exp"]-claims["iat"] > 900
                or "soc.api" not in claims.get("scope", "").split()):
            raise ValueError()
        tenant = UUID(claims["org_id"])
        actor = hmac.digest(master(), (tenant.hex+claims["sub"]).encode(), "sha256").hex()[:24]
    except (jwt.PyJWTError, ValueError, TypeError, AttributeError, KeyError, OverflowError):
        raise HTTPException(401, "Sign in with MFA") from None
    if claims["soc_role"] not in (["owner"] if admin else ["owner","analyst","viewer"]):
        raise HTTPException(403, "Insufficient role")
    return tenant, actor, claims["soc_role"]


@contextmanager
def database(tenant):
    with psycopg.connect(env("DB"), connect_timeout=5) as db:
        db.execute("SELECT set_config('portal.tenant',%s,true)", (str(tenant),))
        yield db


def audit(db, tenant, actor, action, link=None):
    db.execute("INSERT INTO portal.audit(tenant,actor,action,link) VALUES (%s,%s,%s,%s)",
               (tenant, actor, action, link))


def expire():
    with psycopg.connect(env("DB"), connect_timeout=5) as db:
        privileged = db.execute("""SELECT rolsuper OR rolbypassrls OR
          has_schema_privilege(current_user,'portal','CREATE')
          FROM pg_roles WHERE rolname=current_user""").fetchone()
        if not privileged or privileged[0]:
            raise RuntimeError("Use a restricted portal login")
        db.execute("SELECT portal.expire()")


async def cleanup():
    while True:
        await asyncio.sleep(3600)
        try:
            await asyncio.to_thread(expire)
        except psycopg.Error:
            LOG.error("Retention job failed")


@asynccontextmanager
async def lifespan(app):
    master()
    keys()
    for name in ("ISSUER","AUTHORIZE","TOKEN","ORIGIN"):
        endpoint(name)
    for name in ("AUDIENCE","CLIENT","MFA_ACR"):
        env(name)
    await asyncio.to_thread(expire)
    task = asyncio.create_task(cleanup())
    try:
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


api = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@api.middleware("http")
async def security(request: Request, call_next):
    origin = endpoint("ORIGIN").rstrip("/")
    if request.url.scheme != "https":
        return Response(status_code=403)
    if request.headers.get("host") != urlsplit(origin).netloc or request.headers.get("origin", origin) != origin:
        return Response(status_code=403)
    try:
        limit(("ip", request.client.host if request.client else "unknown"), 180)
    except HTTPException:
        return Response(status_code=429)
    response = await call_next(request)
    if response.status_code >= 400:
        LOG.warning("Request denied status=%s", response.status_code)
    response.headers.update({"Cache-Control":"no-store", "X-Content-Type-Options":"nosniff",
        "Referrer-Policy":"no-referrer", "Strict-Transport-Security":"max-age=31536000",
        "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
        "script-src 'self'; style-src 'self'; connect-src 'self' "+endpoint("TOKEN")})
    return response


def bearer(request):
    value = request.headers.get("authorization","")
    if not value.startswith("Bearer ") or len(value)>8192:
        raise HTTPException(401, "Credential required")
    return value[7:]


def operator(request, admin=False):
    tenant, actor, role = identity(bearer(request), admin)
    limit(("user", actor), 60)
    return tenant, actor, role


@api.get("/")
def index():
    return FileResponse(ROOT/"portal.html")


@api.get("/portal.js")
def script():
    return FileResponse(ROOT/"portal.js", media_type="text/javascript")


@api.get("/portal.css")
def style():
    return FileResponse(ROOT/"portal.css", media_type="text/css")


@api.get("/config")
def config():
    return dict(client=env("CLIENT"), authorize=endpoint("AUTHORIZE"), token=endpoint("TOKEN"),
                acr=env("MFA_ACR"), rules=RULE_NAMES)


@api.post("/api/agents")
def issue(request: Request, days: int = 7, rotate: UUID | None = None):
    tenant, actor, _ = operator(request, True)
    if days not in (1,7,30) or request.headers.get("x-confirm") != "summaries":
        raise HTTPException(400, "Confirm summary sharing")
    link = rotate or uuid4()
    secret = secrets.token_urlsafe(32)
    digest = hashlib.sha256(secret.encode()).digest()
    with database(tenant) as db:
        if rotate:
            result = db.execute("""UPDATE portal.links SET digest=%s,expires=now()+interval '30 days'
                                   WHERE id=%s AND expires>now()""", (digest, link))
            if not result.rowcount:
                raise HTTPException(404, "Unknown agent")
        else:
            db.execute("""INSERT INTO portal.links VALUES (%s,%s,%s,now()+interval '30 days',%s)""",
                       (tenant, link, digest, days))
        audit(db, tenant, actor, "rotate" if rotate else "consent", link)
    return {"token":f"{tenant.hex}.{link.hex}.{secret}"}


@api.delete("/api/agents/{link}")
def revoke(link: UUID, request: Request):
    tenant, actor, _ = operator(request, True)
    with database(tenant) as db:
        result = db.execute("DELETE FROM portal.links WHERE id=%s", (link,))
        if not result.rowcount:
            raise HTTPException(404, "Unknown agent")
        audit(db, tenant, actor, "revoke-and-delete", link)
    return Response(status_code=204)


def store(token, summary):
    if not re.fullmatch(r"[a-f0-9]{32}\.[a-f0-9]{32}\.[A-Za-z0-9_-]{43}", token):
        raise HTTPException(401, "Agent credential required")
    org, identifier, secret = token.split(".")
    tenant, link = UUID(org), UUID(identifier)
    limit(("device", hashlib.sha256(token.encode()).digest()), 6)
    with database(tenant) as db:
        row = db.execute("""SELECT digest,retention FROM portal.links
                            WHERE id=%s AND expires>now() FOR UPDATE""", (link,)).fetchone()
        if not row or not secrets.compare_digest(bytes(row[0]), hashlib.sha256(secret.encode()).digest()):
            raise HTTPException(401, "Pair again")
        nonce = secrets.token_bytes(12)
        raw = summary.model_dump_json().encode()
        payload = nonce+AESGCM(master()).encrypt(nonce, raw, tenant.bytes+link.bytes)
        db.execute("""INSERT INTO portal.snapshots(tenant,link,expires,payload)
                      VALUES (%s,%s,now()+make_interval(days=>%s),%s)""", (tenant, link, row[1], payload))
        audit(db, tenant, "agent", "snapshot", link)


@api.post("/api/snapshot")
async def receive(request: Request):
    token = bearer(request)
    if request.headers.get("content-type") != "application/json":
        raise HTTPException(415, "JSON required")
    data = bytearray()
    async for chunk in request.stream():
        if len(data)+len(chunk)>1024:
            raise HTTPException(413, "Summary too large")
        data.extend(chunk)
    try:
        summary = Summary.model_validate_json(bytes(data))
    except ValidationError:
        raise HTTPException(422, "Only aggregate counts and rule IDs accepted") from None
    await run_in_threadpool(store, token, summary)
    return Response(status_code=204)


@api.get("/api/team")
def team(request: Request):
    tenant, actor, role = operator(request)
    with database(tenant) as db:
        items = []
        for link, expiry, days, received, payload in db.execute("""
            SELECT a.id,a.expires,a.retention,s.received,s.payload FROM portal.links a
            LEFT JOIN LATERAL (SELECT received,payload FROM portal.snapshots
              WHERE link=a.id AND expires>now() ORDER BY received DESC LIMIT 1) s ON true
            WHERE a.expires>now() ORDER BY a.expires"""):
            summary = None
            if payload:
                data = bytes(payload)
                summary = json.loads(AESGCM(master()).decrypt(data[:12],data[12:],tenant.bytes+link.bytes))
            items.append(dict(id=link, expires=expiry, days=days, received=received, summary=summary))
        history = []
        if role == "owner":
            history = db.execute("""SELECT recorded,actor,action,link FROM portal.audit
                WHERE expires>now() AND action<>'snapshot' ORDER BY recorded DESC LIMIT 30""").fetchall()
        audit(db, tenant, actor, "view")
    if role == "viewer":
        totals = {level: sum(item["summary"][level] for item in items if item["summary"])
                  for level in ("high", "medium", "low")}
        return dict(role=role, totals=totals, reporting=sum(bool(i["summary"]) for i in items))
    return dict(role=role, agents=items, audit=history)
