"""Offline installation checks and bounded synthetic intake rehearsal."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

import operations
import ops_access
import ops_api
import ops_store as store


def preflight():
    users=ops_access.bootstrap()
    if not isinstance(users,dict) or not any(v[0]=="admin" for v in users.values()):
        raise ValueError("Configure at least one recovery administrator")
    import re
    names=set()
    for digest,(role,name) in users.items():
        if (not re.fullmatch("[a-f0-9]{64}",digest) or role not in (*ops_access.HUMANS,"agent")
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}",name) or name in names):
            raise ValueError("Invalid operator configuration")
        names.add(name)
    store.sign("preflight")
    ops_access.oidc()
    if os.getenv("WLA_SESSION_ONLY")!="1" or int(os.getenv("WLA_REQUESTS_PER_MINUTE","0"))<=0:
        raise ValueError("Require sessions and set a positive per-minute request budget")
    if not 1<=int(os.getenv("WLA_KEEP_DAYS","90"))<=3650:
        raise ValueError("Check pilot retention")
    print("Local settings passed. Check transport, permissions, recovery and identity provider separately.")


def rehearse(seconds):
    start=time.monotonic()
    total=0
    with tempfile.TemporaryDirectory() as tmp, patch.object(store,"ROOT",Path(tmp)), patch.dict(
            os.environ, WLA_EVIDENCE_KEY=secrets.token_hex(32)):
        with store.database() as db, ThreadPoolExecutor(max_workers=4) as pool:
            while True:
                stamp=datetime.now(timezone.utc).isoformat()
                def send(n):
                    batch=[dict(timestamp=stamp,source="access",ip=f"192.0.2.{n+1}",url="/shop",
                                event_id=str(total+i),status=200) for i in range(100)]
                    data=json.dumps(batch).encode()
                    if ops_api.receive(data,str(n))["accepted"]!=100 or ops_api.receive(data,str(n))["duplicates"]!=100:
                        raise RuntimeError("Delivery mismatch")
                list(pool.map(send,range(4)))
                total+=400
                while operations.process(db):
                    db.commit()
                db.commit()
                count,latest=db.execute("SELECT count(*),max(id) FROM events").fetchone()
                if store.get(db,"cursor")!=latest or count!=total:
                    raise RuntimeError("Worker fell behind")
                if time.monotonic()-start>=seconds:
                    break
                time.sleep(min(30,seconds))
            store.verify_journal(db)
            print(json.dumps(dict(seconds=round(time.monotonic()-start,2),events=total,retries=total,
                                  context_overflow=bool(store.get(db,"context_overflow")))))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds",type=int)
    args=parser.parse_args()
    if args.seconds is None:
        preflight()
    elif 0<=args.seconds<=259200:
        rehearse(args.seconds)
    else:
        parser.error("Choose 0 to 259200 seconds")
