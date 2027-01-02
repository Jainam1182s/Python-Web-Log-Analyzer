"""Disposable pilots only. No live logs, outbound alerts or real identities."""
from contextlib import closing
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
import ops_access as access
import ops_api as api
import ops_recovery
import ops_rules
import ops_store as store
from tools.build_demo import http_exercise


class Readiness(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store,"ROOT",self.root/"source"))
        self.enterContext(patch.dict(access.attempts,clear=True))
        self.keys={r:secrets.token_hex(32) for r in (*access.HUMANS,"agent")}
        users={access.digest(v):[k,k] for k,v in self.keys.items()}
        self.enterContext(patch.dict(os.environ,WLA_USERS=json.dumps(users),WLA_SESSION_ONLY="0",
                                     WLA_EVIDENCE_KEY=secrets.token_hex(32),WLA_REQUESTS_PER_MINUTE="0"))
        self.client=self.enterContext(TestClient(api.app))

    def test_protected_route_inventory(self):
        admin={"admin"}
        write=admin|{"analyst"}
        read=write|{"auditor","viewer"}
        grants={"GET /summary":set(access.HUMANS),"GET /alerts":read,"POST /identity/logout":set(access.HUMANS)}
        for name in ("GET /identity/directory","POST /identity/manage","POST /identity/revoke",
                     "POST /policy","POST /analytics","GET /backups","POST /backups",
                     "POST /backups/{identifier}/restore"):
            grants[name]=admin
        for name in ("POST /incident/{number}","GET /incident/{number}/timeline",
                     "GET /incident/{number}/report/{kind}","GET /evidence","POST /evidence","GET /analytics/signals"):
            grants[name]=write
        for name in ("POST /ingest","POST /ingest/security"):
            grants[name]={"agent"}
        public={"GET /","GET /health","GET /identity/config","POST /identity/login","GET /{asset}"}
        self.assertEqual({method+" "+route.path for route in api.app.routes for method in route.methods},public|set(grants))
        for route,allowed in grants.items():
            method,path=route.split()
            path=path.format(number=1,kind="csv",identifier="example")
            for role in set(self.keys).difference(allowed)|{"anonymous"}:
                with self.subTest(role=role,route=route):
                    res=self.client.request(method,path,json={} if method=="POST" else None,
                        headers={"Authorization":"Bearer "+self.keys.get(role,"")})
                    self.assertEqual(res.status_code,403)

    def test_session_budget_idle_and_limits(self):
        headers={"Authorization":"Bearer "+self.keys["admin"]}
        with patch.dict(os.environ,WLA_SESSION_ONLY="1"):
            self.assertEqual(self.client.get("/summary",headers=headers).status_code,403)
            session=self.client.post("/identity/login",json={"key":self.keys["admin"]}).json()["token"]
            headers["Authorization"]="Bearer "+session
            with patch.dict(api._usage,clear=True),patch.dict(os.environ,WLA_REQUESTS_PER_MINUTE="1"):
                self.assertEqual(self.client.get("/summary",headers=headers).status_code,200)
                self.assertEqual(self.client.get("/summary",headers=headers).status_code,429)
            import time
            start=time.time()
            with patch("ops_access.time.time",return_value=start+850):
                self.assertEqual(self.client.get("/alerts",headers={**headers,"X-WLA-Poll":"1"}).status_code,200)
            with patch("ops_access.time.time",return_value=start+910):
                self.assertEqual(self.client.get("/alerts",headers=headers).status_code,403)
        self.assertEqual(self.client.post("/identity/login",content=b"x"*524289).status_code,413)

    def test_migration_and_offline_recovery(self):
        with store.database() as db:
            store.put(db,"check","preserve")
            db.execute("PRAGMA user_version=0")
        with store.database() as db:
            self.assertEqual(store.get(db,"check"),"preserve")
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0],1)
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("PRAGMA user_version=2")
            with self.assertRaises(ValueError):
                store.migrate(db)
        access.manage(dict(action="create",role="viewer",name="alice"),"admin")
        access.login(dict(key=self.keys["admin"]),"local")
        backup=self.root/"bundle"
        target=self.root/"new"
        ops_recovery.copy_bundle(store.ROOT,backup)
        ops_recovery.copy_bundle(backup,target,restore=True)
        with store.database(target) as db:
            self.assertEqual(store.get(db,"check"),"preserve")
        with closing(sqlite3.connect(target/"access.db")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM sessions").fetchone()[0],0)
            self.assertEqual(db.execute("SELECT disabled,credential FROM members").fetchone(),(1,None))
        (backup/"access.db").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            ops_recovery.copy_bundle(backup,self.root/"reject",restore=True)
        self.assertFalse((self.root/"reject").exists())

    def test_group_only_identical_rate_evidence(self):
        rows,_=http_exercise(datetime.now(timezone.utc))
        events=[ops_rules.correlation_row(r,"agent/a",n) for n,r in enumerate(rows)]
        hits=ops_rules.evaluate(events,ops_rules.DEFAULT)
        self.assertEqual(len(hits),3)
        self.assertEqual([h["linked_rules"] for h in hits if "linked_rules" in h],[["Rate limits"]])
        events.append(dict(events[-1],event_id="88",_record=88,_origin="agent/b"))
        self.assertEqual(len(ops_rules.evaluate(events,ops_rules.DEFAULT)),4)
