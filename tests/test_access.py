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

    def test_collector_can_only_submit(self):
        key=self.member("shop","agent")
        self.assertEqual(self.login(key).status_code,403)
        self.assertEqual(self.call("/summary",key).status_code,403)
        self.assertTrue(key.startswith("collector."))
        self.assertEqual(self.call("/alerts",key).status_code,403)
        self.assertEqual(self.call("/identity/directory",key).status_code,403)
        event=dict(timestamp="2026-05-01T00:00:00Z",source="app",ip="127.0.0.1",action="ok",event_id="a")
        self.assertEqual(self.call("/ingest",key,[event]).json()["accepted"],1)
        self.assertEqual(self.call("/ingest",key,[event]).json()["duplicates"],1)
        new=self.call("/identity/manage",self.key,dict(action="rotate",name="shop")).json()["key"]
        self.assertEqual(self.call("/ingest",key,[event]).status_code,403)

        self.assertEqual(self.call("/ingest",new,[event]).status_code,200)
        self.call("/identity/manage",self.key,dict(action="disable",name="shop"))
        self.assertEqual(self.call("/ingest",new,[event]).status_code,403)

    def test_existing_collector_key(self):
        key="device."+secrets.token_urlsafe(36)
        with access.registry() as db:
            db.execute("ALTER TABLE members ADD COLUMN seen INTEGER")
            db.execute("ALTER TABLE members ADD COLUMN health TEXT")
            db.execute("INSERT INTO members(name,role,credential,expires) VALUES(?,?,?,?)",
                       ("shop","agent",access.digest(key),int(time.time())+3600))
        self.assertEqual(access.principal(key),["agent","shop"])
        self.assertEqual(self.login(key).status_code,403)
        self.assertNotIn("health",access.directory()["members"][0])
        self.call("/identity/manage",self.key,dict(action="disable",name="shop"))
        self.assertIsNone(access.principal(key))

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
