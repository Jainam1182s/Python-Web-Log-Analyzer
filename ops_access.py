"""Per-deployment identity registry. Stored separately from recoverable event evidence."""
from contextlib import contextmanager, closing
from functools import lru_cache
from hashlib import sha256
import json
import os
import re
import secrets
import sqlite3
import time
from threading import Lock, BoundedSemaphore

from fastapi import HTTPException
import httpx
import jwt

import ops_store
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.exceptions import InvalidKey

_hash_slots=BoundedSemaphore(2)


def personal_hash(token):
    with _hash_slots:
        verifier=Argon2id(salt=secrets.token_bytes(16),length=32,iterations=3,lanes=1,memory_cost=65536)
        return token[:23]+":"+verifier.derive_phc_encoded(token.encode())


def stored_key(key):
    return personal_hash(key) if key.startswith("person.") else digest(key)


def lookup(db,token):
    if not re.fullmatch(r"person\.[A-Za-z0-9_-]{48}",token):
        return None
    prefix=token[:23]+":"
    row=db.execute("SELECT credential FROM members WHERE substr(credential,1,?)=? AND disabled=0",
                   (len(prefix),prefix)).fetchone()
    if not row:
        return digest(token)  # Previously issued high-entropy keys.
    try:
        with _hash_slots:
            Argon2id.verify_phc_encoded(token.encode(),row[0][len(prefix):])
        return row[0]
    except (InvalidKey,ValueError):
        return None


SCHEMA = """
CREATE TABLE IF NOT EXISTS members(
 name TEXT PRIMARY KEY,role TEXT NOT NULL,credential TEXT UNIQUE,subject TEXT UNIQUE,
 expires INTEGER,disabled INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(
 digest TEXT PRIMARY KEY,handle TEXT UNIQUE,name TEXT,expires INTEGER,seen INTEGER,bootstrap TEXT);
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY,at INTEGER,actor TEXT,action TEXT);
"""
HUMANS=("admin","analyst","viewer","executive","auditor")
mutex=Lock()
attempts={}


@contextmanager
def registry():
    root=ops_store.ROOT
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    with closing(sqlite3.connect(root/"access.db",timeout=5)) as db:
        db.row_factory=sqlite3.Row
        db.executescript(SCHEMA)
        with db:
            yield db


def log(db,actor,action):
    db.execute("INSERT INTO history(at,actor,action) VALUES(?,?,?)",(int(time.time()),actor,action))
    db.execute("DELETE FROM history WHERE id<=(SELECT max(id)-10000 FROM history)")


def digest(text):
    return sha256(text.encode()).hexdigest()


def bootstrap():
    return json.loads(os.getenv("WLA_USERS","{}"))


def limit(peer):
    minute=int(time.monotonic()/60)
    with mutex:
        if attempts.get("minute")!=minute:
            attempts.clear()
            attempts["minute"]=minute
        if attempts.get(peer,0)>=20 or len(attempts)>5000:
            raise HTTPException(429,"Wait a minute before signing in again")
        attempts[peer]=attempts.get(peer,0)+1


def static_user(token):
    if not 40<=len(token)<=8192:
        return None
    return bootstrap().get(digest(token))


def viewer(token):
    if not 40<=len(token)<=256:
        return None
    with registry() as db:
        row=db.execute("SELECT name FROM members WHERE credential=? AND role='viewer' AND disabled=0 AND expires>?",
                       (lookup(db,token),int(time.time()))).fetchone()
        return ["viewer",row["name"]] if row else None


def principal(token, *, refresh=True):
    if not 40<=len(token)<=8192:
        return None
    hashed=digest(token)
    legacy=static_user(token)
    if legacy:
        if legacy[0]!="agent" and os.getenv("WLA_SESSION_ONLY")=="1":
            return None
        return legacy
    now=int(time.time())
    with registry() as db:
        if token.startswith("session."):
            item=db.execute("SELECT * FROM sessions WHERE digest=? AND expires>? AND seen>?",
                            (hashed,now,now-900)).fetchone()
            if not item:
                return None
            if refresh and item["seen"]<now-30:
                db.execute("UPDATE sessions SET seen=? WHERE digest=?",(now,hashed))
            if item["bootstrap"]:
                user=bootstrap().get(item["bootstrap"])
                return user if user and user[1]==item["name"] else None
            row=db.execute("SELECT * FROM members WHERE name=?",(item["name"],)).fetchone()
        elif token.startswith(("collector.", "device.")):  # Accept existing collector keys until rotation.
            row=db.execute("SELECT * FROM members WHERE credential=? AND role='agent'",(hashed,)).fetchone()
        else:
            return None
        if row and not row["disabled"] and row["expires"]>now:
            return [row["role"],row["name"]]
    return None


def manage(body,actor):
    name,role=body.get("name"),body.get("role")
    action=body.get("action")
    if not isinstance(name,str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}",name):
        raise HTTPException(422,"Choose a short alias")
    if name==actor or name in {x[1] for x in bootstrap().values()}:
        raise HTTPException(409,"Protected account")
    with registry() as db:
        db.execute("BEGIN IMMEDIATE")
        existing=db.execute("SELECT * FROM members WHERE name=?",(name,)).fetchone()
        result={}
        if action=="create":
            if role not in (*HUMANS,"agent") or existing:
                raise HTTPException(409,"Invalid role or alias in use")
            subject=body.get("subject") or None
            if subject and (not isinstance(subject,str) or len(subject)>255 or role=="agent" or not oidc()):
                raise HTTPException(422,"SSO is unavailable or subject invalid")
            if subject:
                subject=oidc()["issuer"]+"|"+subject
            key=None if subject else ("collector." if role=="agent" else "person.")+secrets.token_urlsafe(36)
            if key:
                result["key"]=key
            try:
                db.execute("INSERT INTO members(name,role,credential,subject,expires) VALUES(?,?,?,?,?)",
                           (name,role,stored_key(key) if key else None,subject,int(time.time())+90*86400))
            except sqlite3.IntegrityError:
                raise HTTPException(409,"Identity already assigned") from None
        elif not existing:
            raise HTTPException(404,"Unknown account")
        elif action=="disable":
            db.execute("UPDATE members SET disabled=1,credential=NULL WHERE name=?",(name,))
        elif action=="rotate" and not existing["subject"]:
            key=("collector." if existing["role"]=="agent" else "person.")+secrets.token_urlsafe(36)
            result["key"]=key
            db.execute("UPDATE members SET disabled=0,credential=?,expires=? WHERE name=?",
                       (stored_key(key),int(time.time())+90*86400,name))
        elif action=="role" and role in HUMANS and existing["role"]!="agent":
            db.execute("UPDATE members SET role=? WHERE name=?",(role,name))
        elif action=="renew" and existing["subject"]:
            db.execute("UPDATE members SET disabled=0,expires=? WHERE name=?",(int(time.time())+90*86400,name))
        elif action!="disconnect":
            raise HTTPException(422,"Unsupported action")
        db.execute("DELETE FROM sessions WHERE name=?",(name,))
        log(db,actor,action+" "+name+(" / "+role if action in ("create","role") else ""))
        return result


def directory():
    now=int(time.time())
    with registry() as db:
        db.execute("DELETE FROM sessions WHERE expires<=? OR seen<=?",(now,now-900))
        return dict(members=[dict(r) for r in db.execute(
            "SELECT name,role,expires,disabled,subject IS NOT NULL AS sso FROM members ORDER BY name")],
            sessions=[dict(r) for r in db.execute("SELECT handle,name,seen,expires FROM sessions ORDER BY seen DESC")],
            history=[dict(r) for r in db.execute("SELECT at,actor,action FROM history ORDER BY id DESC LIMIT 40")])


def oidc():
    issuer=os.getenv("WLA_ISSUER","")
    if not issuer:
        return {}
    if not re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[0-9]+)?/realms/[a-zA-Z0-9_-]+",issuer):
        raise HTTPException(503,"Invalid identity configuration")
    if not os.getenv("WLA_CLIENT") or not os.getenv("WLA_MFA_ACR") or not os.getenv("WLA_REDIRECT"):
        raise HTTPException(503,"Incomplete identity configuration")
    client=os.environ["WLA_CLIENT"]
    redirect=os.environ["WLA_REDIRECT"]
    if not re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[0-9]+)?/",redirect):
        raise HTTPException(503,"HTTPS console origin required")
    return dict(issuer=issuer,client=client,redirect=redirect)


@lru_cache(maxsize=4)
def keys(issuer):
    return jwt.PyJWKClient(issuer+"/protocol/openid-connect/certs",timeout=5)


def exchange(body):
    cfg=oidc()
    if not cfg:
        raise HTTPException(403,"SSO disabled")
    issuer=cfg["issuer"]
    client=cfg["client"]
    res=httpx.post(issuer+"/protocol/openid-connect/token",timeout=8,follow_redirects=False,
                   data=dict(client_id=client,code=body["code"],code_verifier=body["verifier"],
                             redirect_uri=cfg["redirect"],grant_type="authorization_code"))
    res.raise_for_status()
    token=res.json()["id_token"]
    key=keys(issuer).get_signing_key_from_jwt(token).key
    claims=jwt.decode(token,key,algorithms=["RS256"],issuer=issuer,audience=client,
                      options={"require":["iat","exp","sub","nonce","acr","iss","aud"]})
    if (not isinstance(claims.get("aud"),str) and claims.get("azp")!=client) or (claims["nonce"]!=body["nonce"] or claims.get("azp",client)!=client
            or claims["acr"]!=os.environ["WLA_MFA_ACR"] or claims["exp"]-claims["iat"]>900
            or claims["iss"]!=issuer or not claims["sub"]):
        raise ValueError()
    return issuer+"|"+claims["sub"],claims["exp"]


def login(body,peer):
    limit(peer)
    now=int(time.time())
    expiry=now+8*3600
    token=body.get("key","")
    if not isinstance(token,str) or len(token)>8192 or ("code" in body and "key" in body):
        raise HTTPException(403,"Sign in failed")
    hashed=digest(token)
    user=static_user(token)
    subject=None
    if "code" in body:
        user=None
        try:
            subject,expiry=exchange(body)
            if expiry<=now or expiry>now+900:
                raise ValueError("Invalid session lifetime")
        except (ValueError,TypeError,KeyError,httpx.HTTPError,jwt.PyJWTError,AttributeError):
            raise HTTPException(403,"SSO verification failed") from None
    with registry() as db:
        match=lookup(db,token) if not subject and not user else None
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM sessions WHERE expires<=? OR seen<=?",(now,now-900))
        source=None
        if user:
            source=hashed
        else:
            member=db.execute("""SELECT * FROM members WHERE disabled=0 AND expires>?
                AND (subject=? OR credential=?)""",(now,subject,match)).fetchone()
            if member:
                if match and match==hashed:
                    db.execute("UPDATE members SET credential=? WHERE name=?",(personal_hash(token),member["name"]))
                user=[member["role"],member["name"]]
                expiry=min(expiry,member["expires"])
        if not user or user[0] not in HUMANS:
            log(db,"anonymous","Denied console sign-in")
            db.commit()
            raise HTTPException(403,"Sign in failed")
        secret="session."+secrets.token_urlsafe(36)
        db.execute("INSERT INTO sessions VALUES(?,?,?,?,?,?)",
                   (digest(secret),secrets.token_hex(12),user[1],expiry,now,source))
        log(db,user[1],"Signed in")
        return dict(token=secret,expires=expiry)
