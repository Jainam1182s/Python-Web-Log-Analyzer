import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
import httpx
import jwt

import portal
import private_agent as worker
from scenarios import identity_case


class PrivateTests(unittest.TestCase):
    def test_local_and_consent(self):
        with tempfile.TemporaryDirectory() as d, patch.object(worker, "HOME", Path(d)/"private"):
            path = Path(d)/"sample.jsonl"
            path.write_text("old data\n")
            worker.configure(path)
            with path.open("a") as f:
                f.write(identity_case().to_json(orient="records", lines=True, date_format="iso"))
            worker.collect()
            worker.collect()
            self.assertEqual(len(worker.scan()), 3)
            self.assertNotIn(b"session_id", (worker.HOME/"window").read_bytes())
            calls = []
            def receiver(request):
                calls.append(request)
                return httpx.Response(307, headers={"location":"https://elsewhere.example"})
            with httpx.Client(transport=httpx.MockTransport(receiver)) as client:
                worker.transmit(client)
                self.assertFalse(calls)
                worker.save("pair", dict(origin="https://team.example", token="fake", categories=False))
                worker.transmit(client)
                self.assertEqual(len(calls), 1)
                data = json.loads(calls[0].content)
                self.assertEqual(set(data), {"high","medium","low","categories"})
                self.assertEqual(data.pop("categories"), [])
                self.assertEqual(sum(data.values()), 3)
                self.assertEqual(len(worker.read("review")["detailed"]["categories"]), 3)
            with patch("private_agent.time.time",return_value=time.time()+86500):
                self.assertEqual(worker.snapshot(), [])


class PortalTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {
            "PORTAL_KEY":Fernet.generate_key().decode(), "PORTAL_ORIGIN":"https://team.example",
            "PORTAL_ISSUER":"https://auth.example", "PORTAL_TOKEN":"https://auth.example/token",
            "PORTAL_AUTHORIZE":"https://auth.example/login", "PORTAL_MFA_ACR":"verified-mfa",
            "PORTAL_CLIENT":"soc", "PORTAL_AUDIENCE":"alerts"}))
        portal.master.cache_clear()
        self.addCleanup(portal.master.cache_clear)
        portal.buckets.clear()
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        stub = self.enterContext(patch("portal.keys"))
        stub.return_value.get_signing_key_from_jwt.return_value = SimpleNamespace(key=self.key.public_key())
        self.org = str(uuid4())

    def headers(self, **overrides):
        now = int(time.time())
        claims = dict(sub="operator", iss="https://auth.example", aud="alerts", azp="soc",
                      exp=now+300, iat=now, scope="soc.api", acr="verified-mfa",
                      soc_role="owner", org_id=self.org)
        token = jwt.encode({**claims, **overrides}, self.key, algorithm="RS256")
        return {"Authorization":"Bearer "+token, "X-Confirm":"summaries"}

    def test_claims(self):
        for changes in [dict(acr="password"), dict(aud="wrong"), dict(exp=0),
                        dict(scope="other"), dict(azp="other"), dict(soc_role="guest")]:
            with self.assertRaises(portal.HTTPException):
                portal.identity(self.headers(**changes)["Authorization"][7:])
        portal.identity(self.headers()["Authorization"][7:])
        for _ in range(3):
            portal.limit("test", 3)
        with self.assertRaises(portal.HTTPException):
            portal.limit("test", 3)

    def test_reject_raw(self):
        client = TestClient(portal.api, base_url="https://team.example")
        for extra in [dict(ip="192.0.2.1"), dict(categories=[41]), dict(high=True), dict(low=-1)]:
            with self.assertLogs(portal.LOG, level="WARNING") as rejected:
                res = client.post("/api/snapshot", headers={"Authorization":"Bearer test"},
                              json=dict(dict(high=1,medium=0,low=0), **extra))
            self.assertIn("status=422", rejected.output[0])
            self.assertNotIn("192.0.2.1", str(rejected.output))
            self.assertEqual(res.status_code, 422)
            self.assertNotIn("192.0.2.1", res.text)

    @unittest.skipUnless(os.getenv("PORTAL_INTEGRATION")=="1","Dedicated portal database required")
    def test_isolation_and_lifecycle(self):
        with self.assertLogs(portal.LOG, level="WARNING") as denials, TestClient(
                portal.api, base_url="https://team.example") as c:
            a, b, analyst = self.headers(), self.headers(org_id=str(uuid4())), self.headers(soc_role="analyst")
            self.assertEqual(c.get("/").status_code, 200)
            self.assertEqual(c.get("http://team.example/").status_code,403)
            self.assertEqual(c.get("/api/team",headers={**a,"Origin":"https://foreign.example"}).status_code,403)
            self.assertEqual(c.post("/api/agents",headers=analyst).status_code,403)
            token = c.post("/api/agents",headers=a).json()["token"]
            device = {"Authorization":"Bearer "+token}
            data = dict(high=1,medium=0,low=0,categories=[17])
            self.assertEqual(c.post("/api/snapshot",headers=device,json=data).status_code,204)
            self.assertEqual(c.get("/api/team",headers=device).status_code,401)
            item = c.get("/api/team",headers=analyst).json()["agents"][0]
            self.assertEqual(item["summary"],data)
            viewer = self.headers(soc_role="viewer")
            self.assertEqual(c.get("/api/team",headers=viewer).json(),
                             dict(role="viewer", reporting=1, totals=dict(high=1,medium=0,low=0)))
            self.assertEqual(c.post("/api/agents",headers=viewer).status_code,403)
            self.assertEqual(c.delete("/api/agents/"+item["id"],headers=viewer).status_code,403)
            self.assertEqual(c.get("/api/team",headers=b).json()["agents"],[])
            url = "/api/agents/"+item["id"]
            self.assertEqual(c.delete(url,headers=b).status_code,404)
            self.assertEqual(c.delete(url,headers=analyst).status_code,403)
            new = c.post("/api/agents?rotate="+item["id"],headers=a).json()["token"]
            self.assertEqual(c.post("/api/snapshot",headers=device,json=data).status_code,401)
            self.assertEqual(c.delete(url,headers=a).status_code,204)
            self.assertEqual(c.post("/api/snapshot",headers={"Authorization":"Bearer "+new},json=data).status_code,401)
            self.assertEqual(c.get("/api/team",headers=a).json()["agents"],[])
            with portal.database(self.org) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM portal.snapshots").fetchone()[0],0)
                self.assertGreater(db.execute("SELECT count(*) FROM portal.audit").fetchone()[0],0)
                db.execute("""INSERT INTO portal.links VALUES
                    (%s,%s,%s,now()-interval '1 day',1)""",(self.org,uuid4(),b"expired"))
            portal.expire()
            with portal.database(self.org) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM portal.links").fetchone()[0],0)
            with self.assertRaises(portal.psycopg.errors.InsufficientPrivilege):
                with portal.database(self.org) as db:
                    db.execute("""INSERT INTO portal.links VALUES
                        (%s,%s,%s,now(),1)""",(uuid4(),uuid4(),b"foreign"))
        self.assertTrue(any("status=403" in line for line in denials.output))
