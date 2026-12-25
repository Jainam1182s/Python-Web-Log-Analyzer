"""Loopback FastAPI receiver. The dashboard and API share the same event store."""
import json
import re
import socket
import threading
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
import uvicorn

from analyzer import detect, prepare_events
from events import frame, normalize
import monitor
import storage

api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
PORT = 8765
MAX_BYTES = 512 * 1024
SERVER = None
START = threading.Lock()


def authorize(host, request):
    site = monitor.SITES.get(host)
    auth = request.headers.get("authorization", "")
    if not site or not auth.startswith("Bearer ") or not site.matches(auth[7:]):
        raise HTTPException(403, "Verified connection and current key required")
    if time.monotonic() >= site.valid_until:
        raise HTTPException(503, "Waiting for website verification")
    return site


def save_batch(host, delivery, rows):
    # One delivery is one database row. A connection retry cannot duplicate it.
    placeholder = "%s" if storage.remote() else "?"
    with storage.operational("site_batches") as db:
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS site_delivery ON site_batches(case_key)")
        sql = f"INSERT INTO site_batches(case_key,payload) VALUES ({placeholder},{placeholder}) ON CONFLICT(case_key) DO NOTHING"
        return db.execute(sql, (host+":"+delivery, json.dumps(rows))).rowcount


def recent(host, limit=10000):
    mark = "%s" if storage.remote() else "?"
    rows = []
    with storage.operational("site_batches") as db:
        # Host is validated by monitor.domain. A colon separates it from delivery IDs.
        sql = f"SELECT payload FROM site_batches WHERE case_key LIKE {mark} ORDER BY id DESC LIMIT {mark}"
        for (payload,) in db.execute(sql, (host+":%", limit)):
            rows.extend(reversed(json.loads(payload)))
            if len(rows) >= limit:
                break
    return frame(list(reversed(rows[:limit])))


@api.get("/health")
def health():
    return {"status":"ok"}


@api.post("/v1/sites/{host}/events")
async def ingest(host: str, request: Request):
    authorize(host, request)
    delivery = request.headers.get("x-delivery-id","")
    if not re.fullmatch("[0-9a-f]{64}", delivery):
        raise HTTPException(400, "Delivery ID required")
    body = bytearray()
    async for part in request.stream():
        if len(body)+len(part) > MAX_BYTES:
            raise HTTPException(413, "Batch too large")
        body.extend(part)
    try:
        lines = body.decode("utf8").splitlines()
        if not 1 <= len(lines) <= 100:
            raise ValueError()
        rows = [normalize(line) for line in lines]
        for row in rows:
            row["asset"] = host
            row["criticality"] = "standard"
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        raise HTTPException(422, "Send 1 to 100 valid normalized events") from None
    site = authorize(host, request)
    created = await run_in_threadpool(save_batch, host, delivery, rows)
    if created:
        site.dirty.set()
    return {"accepted":len(rows) if created else 0, "duplicate":not bool(created)}


@api.get("/v1/sites/{host}/status")
def status(host: str, request: Request):
    site = authorize(host, request)
    with site.lock:
        latest = site.samples[0] if site.samples else None
    return {"host":host, "latest":latest}


def summary(host):
    data, repeats = prepare_events(recent(host))
    findings = detect(data, varied_paths=True)
    return {"analyzed":len(data), "repeats":repeats,
            "findings":json.loads(findings.to_json(orient="records", date_format="iso"))}


@api.get("/v1/sites/{host}/findings")
def findings(host: str, request: Request):
    authorize(host, request)
    return summary(host)


def start():
    global SERVER
    with START:
        if SERVER and SERVER.started:
            return
        listener = socket.socket()
        try:
            listener.bind(("127.0.0.1", PORT))
            server = uvicorn.Server(uvicorn.Config(api, host="127.0.0.1", port=PORT,
                access_log=False, proxy_headers=False, limit_concurrency=12, log_level="warning"))
            worker = threading.Thread(target=server.run, kwargs={"sockets":[listener]}, daemon=True)
            worker.start()
            for _ in range(100):
                if server.started:
                    SERVER = server
                    return
                time.sleep(.02)
            server.should_exit = True
            raise OSError("Receiver unavailable")
        except Exception:
            listener.close()
            raise
