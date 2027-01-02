"""Browser and worker controls using temporary credentials and a disposable journal."""
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

import ops_access as access
import ops_api as api
import ops_backup as copies
import ops_store as store
import storage
import large


class ConsoleProtection(unittest.TestCase):
    def setUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store,"ROOT",root))
        self.enterContext(patch.dict(os.environ,WLA_USERS="{}",WLA_EVIDENCE_KEY=secrets.token_hex(32),
                                     WLA_PUBLIC_ORIGIN="",WLA_REQUESTS_PER_MINUTE="600"))
        self.enterContext(patch.dict(access.attempts,clear=True))
        self.enterContext(patch.dict(api._usage,clear=True))
        self.origin="https://console.example"
        self.client=self.enterContext(TestClient(api.app,base_url=self.origin))
        self.headers={"X-WLA-Console":"1","Origin":self.origin}

    def test_cookie_and_revocation(self):
        key=access.manage(dict(action="create",name="sam",role="viewer"),"owner")["key"]
        with access.registry() as db:
            stored=db.execute("SELECT credential FROM members").fetchone()[0]
        self.assertIn("$argon2id$",stored)
        self.assertNotIn(key,stored)
        def login(value,headers):
            return self.client.post("/identity/login",json={"key":value},headers=headers)
        self.assertEqual(login(key,dict(self.headers,Origin="https://other.example")).status_code,403)
        self.assertEqual(login(key[:23]+"x"*32,self.headers).status_code,403)
        response=login(key,self.headers)
        self.assertEqual(set(response.json()),{"expires"})
        for flag in ("HttpOnly","Secure","SameSite=strict","Path=/","__Host-wla="):
            self.assertIn(flag,response.headers["set-cookie"])
        token=self.client.cookies.get(api.COOKIE)
        self.assertEqual(self.client.get("/summary").status_code,403)
        self.assertEqual(self.client.get("/summary",headers=self.headers).status_code,200)
        self.assertEqual(self.client.get("/backups",headers=self.headers).status_code,403)
        self.assertEqual(self.client.post("/identity/logout",headers=self.headers).status_code,200)
        self.assertIsNone(self.client.cookies.get(api.COOKIE))
        self.assertIsNone(access.principal(token))

    def test_legacy_rotation(self):
        key="person."+secrets.token_urlsafe(36)
        with access.registry() as db:
            db.execute("INSERT INTO members(name,role,credential,expires) VALUES(?,?,?,?)",
                       ("sam","viewer",access.digest(key),4000000000))
        access.login({"key":key},"local")
        with access.registry() as db:
            self.assertIn("$argon2id$",db.execute("SELECT credential FROM members").fetchone()[0])
        access.manage(dict(action="rotate",name="sam"),"owner")
        self.assertIsNone(access.viewer(key))

    def test_identifier_limits_and_literal_values(self):
        with self.assertRaises(ValueError),storage.operational("unrecognized"):
            pass
        with self.assertRaises(ValueError):
            large.predicate(("Unregistered","access",[],"bad field"))
        with store.database() as db:
            with self.assertRaises(ValueError):
                list(store.matching(db,{"unexpected":"x"}))
            self.assertEqual(list(store.matching(db,{"account":"O'Reilly"})),[])

    def test_automatic_retention_retry_and_restore(self):
        with store.database() as db:
            store.put(db,"example",123)
        manual=copies.create()
        copies.scheduled(0)
        for day in range(9):
            with patch("ops_backup.time.time",return_value=1800000000+day*86400):
                copies.scheduled(24)
                copies.scheduled(24)
        self.assertEqual(len(copies.catalog()),8)
        self.assertTrue(copies.backup_dir(manual["id"]).is_dir())
        with store.database() as db:
            status=store.get(db,"automatic_backup")
        recovery=copies.create(status["id"])
        with store.database((store.ROOT/recovery["location"]).parent) as db:
            self.assertEqual(store.get(db,"example"),123)
        with patch("ops_backup.time.time",return_value=status["last"]+86400), patch.object(
                copies,"create",side_effect=copies.StorageFull) as create:
            copies.scheduled(24)
            copies.scheduled(24)
            create.assert_called_once()
        with store.database() as db:
            failure=store.get(db,"automatic_backup")
            self.assertEqual(failure["last"],status["last"])
            self.assertEqual(failure["error"],"StorageFull")
