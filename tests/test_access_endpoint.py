import json
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
import ops_access as access
import ops_api
import ops_endpoint as ep
import ops_store


class IdentityTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(ops_store, "ROOT", root))
        self.enterContext(patch.dict(access.attempts,clear=True))
        self.key=secrets.token_urlsafe(36)
        self.enterContext(patch.dict(os.environ, WLA_USERS=json.dumps({access.digest(self.key):["admin","owner"]}),
                                    WLA_ISSUER="", WLA_EVIDENCE_KEY=secrets.token_hex(32)))
        self.api=self.enterContext(TestClient(ops_api.app))

    def call(self,route,key,body=None):
        return self.api.request("GET" if body is None else "POST",route,json=body,
                                headers={"Authorization":"Bearer "+key})

    def member(self,name,role):
        return self.call("/identity/manage",self.key,dict(action="create",name=name,role=role)).json()["key"]

    def login(self,key):
        return self.api.post("/identity/login",json={"key":key})

    def test_role_changes_and_revocation(self):
        key=self.member("pat","viewer")
        self.assertEqual(self.call("/summary",key).json()["role"],"viewer")
        self.assertEqual(self.call("/alerts",key).status_code,403)
        session=self.login(key).json()["token"]
        self.assertEqual(self.call("/summary",session).status_code,200)
        self.assertEqual(self.call("/identity/directory",session).status_code,403)
        self.assertEqual(self.call("/identity/manage",session,dict(action="role",role="admin",name="pat")).status_code,403)
        listing=self.call("/identity/directory",self.key).json()
        self.assertNotIn(key,json.dumps(listing))
        self.assertNotIn(session,json.dumps(listing))
        self.call("/identity/revoke",self.key,dict(handle=listing["sessions"][0]["handle"]))
        self.assertEqual(self.call("/summary",session).status_code,403)
        session=self.login(key).json()["token"]
        self.call("/identity/manage",self.key,dict(action="role",name="pat",role="analyst"))
        self.assertEqual(self.call("/summary",session).status_code,403)
        self.assertEqual(self.call("/summary",self.login(key).json()["token"]).json()["role"],"analyst")
        self.call("/identity/manage",self.key,dict(action="disable",name="pat"))
        self.assertEqual(self.login(key).status_code,403)

    def test_timeout_logout_and_bootstrap(self):
        session=self.login(self.key).json()["token"]
        self.call("/identity/logout",session,{})
        self.assertEqual(self.call("/summary",session).status_code,403)
        session=self.login(self.key).json()["token"]
        with patch.dict(os.environ,WLA_USERS="{}"):
            self.assertEqual(self.call("/summary",session).status_code,403)
        with patch("ops_access.time.time",return_value=time.time()+901):
            self.assertEqual(self.call("/summary",session).status_code,403)
        self.assertEqual(self.call("/identity/manage",self.key,dict(action="disable",name="owner")).status_code,409)

    def test_device_is_not_a_person(self):
        key=self.member("desk","agent")
        self.assertEqual(self.login(key).status_code,403)
        self.assertEqual(self.call("/summary",key).status_code,403)
        self.assertEqual(self.call("/device/health",key,{"status":"ready"}).status_code,200)
        self.assertEqual(self.call("/identity/directory",self.key).json()["members"][0]["health"],"ready")
        event=dict(timestamp="2026-05-01T00:00:00Z",source="app",ip="127.0.0.1",action="ok",event_id="a")
        self.assertEqual(self.call("/ingest",key,[event]).json()["accepted"],1)
        self.assertEqual(self.call("/ingest",key,[event]).json()["duplicates"],1)
        self.call("/identity/manage",self.key,dict(action="rotate",name="desk"))
        self.assertEqual(self.call("/ingest",key,[event]).status_code,403)

    def test_issuer_binding_and_mfa(self):
        with patch.dict(os.environ,WLA_ISSUER="https://example.org/realms/team",WLA_CLIENT="test",
                        WLA_REDIRECT="https://team.example.org/",WLA_MFA_ACR="2"):
            self.call("/identity/manage",self.key,dict(action="create",name="lex",role="viewer",subject="user"))
            with patch.object(access,"exchange",return_value=("wrong|user",time.time()+90)):
                self.assertEqual(self.api.post("/identity/login",json={"code":"example"}).status_code,403)
            with patch.object(access,"exchange",return_value=(os.environ["WLA_ISSUER"]+"|user",time.time()+90)):
                result=self.api.post("/identity/login",json={"code":"example"})
                self.assertEqual(self.call("/summary",result.json()["token"]).json()["actor"],"lex")
            with patch.object(access,"keys"),patch.object(access.httpx,"post"),patch.object(access.jwt,"decode",
                    return_value={"nonce":"n","acr":"1"}):
                with self.assertRaises(ValueError):
                    access.exchange(dict(code="test",verifier="v",nonce="n"))

    def test_read_only_roles(self):
        for role in ("executive","auditor"):
            secret=self.member(role,role)
            session=self.login(secret).json()["token"]
            result=self.call("/summary",session).json()
            self.assertEqual("audit" in result,role=="auditor")
            self.assertEqual(self.call("/alerts",session).status_code,200 if role=="auditor" else 403)
            for url in ("/identity/directory","/incident/1/timeline","/backups"):
                self.assertEqual(self.call(url,session).status_code,403)
            self.assertEqual(self.call("/identity/logout",session,{}).status_code,200)

    def test_rate_limit(self):
        for _ in range(20):
            self.assertEqual(self.login("bad").status_code,403)
        self.assertEqual(self.login("bad").status_code,429)


class EndpointTests(unittest.TestCase):
    def test_resume_and_deduplication(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        db=ep.connect(root)
        self.addCleanup(db.close)
        now=int(time.time())
        rows=[[n,now+n-6,4625] for n in range(1,6)]
        source=lambda _:{"Security":dict(status="Ready",events=rows,cursor=5)}
        self.assertEqual(ep.poll(db,source),1)
        self.assertEqual(ep.poll(db,source),0)
        self.assertEqual(len(ep.summary(root)[2]),5)
        self.assertEqual(ep.poll(db,lambda _:{}),0)
        self.assertEqual(db.execute("SELECT cursor FROM sources WHERE name='Security'").fetchone()[0],5)
        self.assertEqual(ep.poll(db,lambda _:{"Security":dict(status="Ready",events=[[6,now,1102]],cursor=6)}),1)

    @unittest.skipUnless(os.name=="nt","Windows tray")
    def test_missing_tray_stops_collection(self):
        import pywintypes
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        with patch.object(ep,"ROOT",root), patch("win32event.CreateMutex"), patch("win32api.GetLastError",return_value=0), \
                patch("win32gui.RegisterClass",return_value=1),patch("win32gui.CreateWindow",return_value=1), \
                patch("win32gui.Shell_NotifyIcon",side_effect=pywintypes.error(5,"Shell_NotifyIcon","Denied")), \
                patch("time.sleep"),patch.object(ep,"poll") as poll:
            ep.tray()
            poll.assert_not_called()
        self.assertIn("tray unavailable",ep.summary(root)[0])

    def test_retention_and_false_positives(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        db=ep.connect(root)
        self.addCleanup(db.close)
        rows=[[1,1,1102],[2,int(time.time()),4624]]
        ep.poll(db,lambda _:{"Security":dict(status="Ready",events=rows,cursor=2)})
        self.assertEqual([r["priority"] for r in ep.summary(root)[2]],["Info"])
