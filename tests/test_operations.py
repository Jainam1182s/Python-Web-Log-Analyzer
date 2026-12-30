from datetime import datetime, timezone, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from events import normalize
import operations as worker
import ops_api
import ops_cloud
import ops_store as store
import ops_rules as rules
from tests.test_cloud_and_signals import login


class Operations(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(store,"ROOT",self.root))
        self.keys = {r:os.urandom(24).hex() for r in ("admin","viewer","analyst","agent")}
        users = {sha256(v.encode()).hexdigest():[k,k] for k,v in self.keys.items()}
        self.enterContext(patch.dict(os.environ,dict(WLA_USERS=json.dumps(users),
            WLA_IMPORT_LOCAL="0",WLA_EVIDENCE_KEY=os.urandom(32).hex(),WLA_KEEP_DAYS="30",
            WLA_WEBHOOK="https://example.invalid",WLA_TEAMS="",WLA_SLACK="",WLA_SMTP="")))
        self.rows = [dict(json.loads(r),event_id=str(i)) for i,r in enumerate(Path("samples/sample.jsonl").read_text().splitlines())]
        self.api = self.enterContext(TestClient(ops_api.app))

    def call(self,path,role="admin",body=None):
        return self.api.request("GET" if body is None else "POST",path,json=body,
            headers={"Authorization":"Bearer "+self.keys[role]})

    def feed(self):
        return self.call("/ingest","agent",self.rows).json()

    def test_combined_search_and_activity(self):
        self.feed()
        self.assertEqual(self.call("/ingest","agent",[]).status_code,422)
        summary = self.call("/summary").json()
        self.assertIn("agent/agent",summary["inputs"])
        self.assertNotIn("inputs",self.call("/summary","viewer").json())
        self.assertEqual(summary["rejected_batches"],1)
        self.assertGreaterEqual(summary["free_mb"],0)
        filters = dict(ip="192.0.2.42",account="user-17",source="auth",
                       start="2026-10-10",end="2026-10-10")
        self.assertEqual(self.call("/evidence","viewer",filters).status_code,403)
        hits = self.call("/evidence","analyst",filters).json()
        self.assertTrue(hits[0]["valid"])
        self.assertEqual(self.call("/evidence?before=1",body=filters).json(),[])
        self.assertEqual(self.call("/evidence",body=dict(filters,ip="192.0.2.99")).json(),[])
        self.assertEqual(self.call("/evidence",body=dict(filters,end="2026-10-09")).status_code,422)
        self.assertEqual(self.call("/evidence",body={"unknown":"x"}).status_code,422)

    def test_reports(self):
        import csv
        import io
        self.rows.append(dict(self.rows[3],event_id="role",timestamp="2026-10-10T09:02:00Z",
                              source="cloud",action="role_change",resource="example.invalid"))
        self.feed()
        with store.database() as db:
            store.put(db,"policy",dict(rules.DEFAULT,indicators=["example.invalid"]))
            worker.process(db)
        alerts=self.call("/alerts").json()
        case=next(a for a in alerts if a["rule"]=="Sign-in then sensitive operation")
        for a in alerts:
            self.assertEqual(self.call(f"/incident/{a['id']}/report/csv").status_code,200,a["rule"])
        route="/incident/"+str(case["id"])
        cmd=dict(status="Escalated",owner="analyst",note='  =1+1, "test"\nnext')
        self.call(route,"analyst",cmd)
        path=route+"/report/"
        for kind in ("pdf","csv"):
            for role in ("viewer","agent"):
                self.assertEqual(self.call(path+kind,role).status_code,403)
            self.assertEqual(self.api.get(path+kind).status_code,403)
        result=self.call(path+"csv","analyst")
        self.assertEqual(result.headers["cache-control"],"no-store")
        self.assertIn("attachment",result.headers["content-disposition"])
        rows=list(csv.DictReader(io.StringIO(result.content.decode("utf-8-sig"))))
        self.assertEqual(len(rows),11)
        self.assertEqual([r["timestamp"] for r in rows],sorted(r["timestamp"] for r in rows))
        self.assertEqual({r["account"] for r in rows},{"user-17"})
        self.assertEqual(rows[6]["action"],"role_change")
        self.assertEqual(rows[0]["notes"],"'"+cmd["note"])
        pdf=self.call(path+"pdf")
        self.assertTrue(pdf.content.startswith(b"%PDF") and pdf.content.rstrip().endswith(b"%%EOF"))
        self.assertIn(sha256(pdf.content).hexdigest(),str(self.call("/summary").json()["audit"]))
        self.assertEqual(self.call(path+"html").status_code,404)
        self.assertEqual(self.call("/incident/999/report/pdf").status_code,404)
        with patch("ops_reports.LIMIT",2):
            self.assertEqual(self.call(path+"csv").status_code,409)
        with store.database() as db:
            db.execute("UPDATE events SET payload='{}' WHERE id=1")
        self.assertEqual(self.call(path+"pdf").status_code,409)
        with store.database() as db:
            db.execute("DELETE FROM events")
        self.assertEqual(self.call(path+"csv").status_code,409)

    def test_same_time_agent_events(self):
        row = dict(source="access", timestamp="2026-01-01T00:00:00Z",
                   ip="192.0.2.1", status=401, url="/account")
        self.rows = [dict(row, event_id=str(i)) for i in range(4)]
        self.assertEqual(self.feed()["accepted"], 4)
        self.assertEqual(self.feed()["accepted"], 0)
        self.assertEqual(self.call("/policy", "admin", rules.DEFAULT).json(), [])
        self.rows.append(dict(row, event_id="4"))
        self.assertEqual(self.feed()["accepted"], 1)
        self.assertEqual(self.feed()["accepted"], 0)
        self.assert_detection("Repeated denials", 5)

    def assert_detection(self, rule, count):
        preview = self.call("/policy", "admin", rules.DEFAULT).json()
        self.assertEqual([f["events"] for f in preview if f["rule"] == rule], [count])
        with store.database() as db:
            worker.process(db)
            found = db.execute("SELECT detail FROM alerts WHERE rule=?", (rule,))
            self.assertEqual([json.loads(r[0])["events"] for r in found], [count])

    def test_identical_imports_without_ids(self):
        row = normalize(json.dumps(login("Failure")))
        for origin in ("site/test", "collector"):
            events = [rules.correlation_row(row, origin, i) for i in range(3)]
            self.assertEqual(rules.evaluate(events, rules.DEFAULT), [])

    def test_same_time_cloud_events(self):
        now = datetime.now(timezone.utc)
        page = [dict(login("Failure"), eventID=str(i)) for i in range(3)]
        with store.database() as db, patch("ops_cloud.pages", return_value=[page]):
            self.assertEqual(ops_cloud.sync(db, "aws", "test", now), (3, 0))
            self.assertEqual(ops_cloud.sync(db, "aws", "test", now), (0, 0))
        self.assert_detection("Account failures", 3)

    def test_api_and_retries(self):
        self.assertEqual(self.api.get("/summary").status_code,403)
        for path in ("/summary","/alerts","/evidence?field=account"):
            self.assertEqual(self.call(path,"agent").status_code,403)
        self.assertEqual(self.call("/ingest","admin",self.rows).status_code,403)
        self.assertEqual(self.feed()["accepted"],len(self.rows))
        self.assertEqual(self.feed()["accepted"],0)
        with store.database() as db, patch("operations.deliver",side_effect=TimeoutError):
            worker.tick(db)
            self.assertGreater(db.execute("SELECT count(*) FROM outbox").fetchone()[0],0)
        with store.database() as db, patch("operations.deliver") as sender:
            db.execute("UPDATE outbox SET due=0")
            db.commit()
            worker.tick(db)
            self.assertTrue(sender.called)
        self.assertEqual(self.api.get("/health").status_code,204)
        row = self.call("/alerts","viewer").json()[0]
        self.assertNotIn("detail",row)
        self.assertEqual(self.call("/evidence?field=ip","viewer").status_code,403)
        cmd = dict(status="Escalated",owner="test",note="review")
        path = "/incident/"+str(row["id"])
        self.assertEqual(self.call(path,"viewer",cmd).status_code,403)
        self.assertTrue(self.call(path,"analyst",cmd).json()["saved"])
        self.assertEqual(self.call("/alerts?status=Escalated").json()[0]["owner"],"test")
        self.assertNotIn("audit",self.call("/summary","analyst").json())
        self.assertTrue(self.call("/evidence?field=account&value=user-17").json()[0]["valid"])
        self.assertEqual(self.call("/policy","analyst",rules.DEFAULT).status_code,403)
        self.assertTrue(self.call("/policy","admin",rules.DEFAULT).json())
        self.assertTrue(self.call("/policy?preview=false","admin",rules.DEFAULT).json()["saved"])

    def test_console_recovery(self):
        import sqlite3
        from contextlib import closing
        case = self.critical_case()
        route = "/incident/"+str(case["id"])
        self.call(route,"analyst",dict(owner="soc",status="Escalated",note="original"))
        saved = self.call("/backups",body={})
        self.assertEqual(saved.status_code,200)
        item = saved.json()
        self.assertEqual(item["counts"]["events"],5)
        self.assertEqual(item["counts"]["reviews"],1)
        self.assertEqual(self.call("/backups").json()[0]["id"],item["id"])
        self.call(route,"analyst",dict(owner="soc",status="Resolved",note="later"))
        restore = "/backups/"+item["id"]+"/restore"
        locations = set()
        for _ in range(2):
            response = self.call(restore,body={})
            self.assertEqual(response.status_code,200)
            self.assertIn(dict(id=case["id"], priority="Critical", status="Escalated"),
                          response.json()["recent"])
            location = response.json()["location"]
            locations.add(location)
            self.assertTrue(location.startswith("recovered/"))
            with closing(sqlite3.connect(self.root/location)) as db:
                self.assertEqual(db.execute("SELECT status,note FROM alerts WHERE id=?",
                                            (case["id"],)).fetchone(),("Escalated","original"))
                self.assertEqual(db.execute("SELECT count(*) FROM reviews").fetchone()[0],1)
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0],"ok")
        self.assertEqual(len(locations),2)
        self.assertEqual(self.call("/alerts?priority=Critical").json()[0]["note"],"later")
        audit = str(self.call("/summary").json()["audit"])
        self.assertIn("Backup verified",audit)
        self.assertIn("Recovery verified",audit)

    def test_backup_permissions(self):
        self.assertEqual(self.api.get("/backups").status_code,403)
        self.assertEqual(self.call("/backups").json(),[])
        for role in ("viewer","agent","analyst"):
            self.assertEqual(self.call("/backups",role).status_code,403)
            self.assertEqual(self.call("/backups",role,{}).status_code,403)
            self.assertEqual(self.call("/backups/example/restore",role,{}).status_code,403)
        for name in ("journal.db","bad","1234567890-0000000000000000"):
            self.assertIn(self.call("/backups/"+name+"/restore",body={}).status_code,(404,409))
        self.assertFalse((self.root/"recovered").exists())

    def test_backup_integrity(self):
        import sqlite3
        from contextlib import closing
        self.critical_case()
        item = self.call("/backups",body={}).json()
        restore = "/backups/"+item["id"]+"/restore"
        with patch.dict(os.environ, WLA_EVIDENCE_KEY=os.urandom(32).hex()):
            self.assertEqual(self.call(restore,body={}).status_code,409)
        # A valid SQLite file with a modified non-event table must also fail.
        with closing(sqlite3.connect(self.root/item["location"])) as db:
            db.execute("UPDATE alerts SET note='modified'")
            db.commit()
        self.assertEqual(self.call(restore,body={}).status_code,409)
        self.assertFalse(list((self.root/"recovered").iterdir()))
        with store.database() as db:
            db.execute("UPDATE events SET payload='{}' WHERE id=1")
        self.assertEqual(self.call("/backups",body={}).status_code,409)
        self.assertEqual(len(self.call("/backups").json()),1)
        self.assertEqual(len(list((self.root/"backups").iterdir())),1)

    def test_backup_capacity_and_busy(self):
        import ops_backup
        with ops_backup.busy:
            self.assertEqual(self.call("/backups",body={}).status_code,409)
        with patch("ops_backup.shutil.disk_usage") as disk:
            disk.return_value.free = 0
            self.assertEqual(self.call("/backups",body={}).status_code,507)
        self.assertEqual(self.call("/backups").json(),[])
        self.assertEqual(self.call("/backups",body={}).status_code,200)

    def test_recovery_isolation_and_retention(self):
        self.feed()
        with store.database(self.root/"other") as db:
            self.assertFalse(list(store.search(db,"ip","")))
        store.snapshot(self.root/"journal.db",self.root/"backup.db")
        store.snapshot(self.root/"backup.db",self.root/"restore"/"journal.db")
        with self.assertRaises(FileExistsError):
            store.snapshot(self.root/"backup.db",self.root/"journal.db")
        with store.database(self.root/"restore") as db:
            self.assertEqual(len(list(store.search(db,"ip",""))),len(self.rows))
            db.execute("UPDATE events SET payload='{}' WHERE id=1")
            with self.assertRaises(ValueError):
                worker.process(db)
            self.assertFalse(store.get(db,"cursor"))
        with store.database() as db:
            worker.process(db)
            now = datetime.now(timezone.utc)+timedelta(days=32)
            worker.maintain(db,now)
            worker.maintain(db,now)
            self.assertEqual(db.execute("SELECT count(*) FROM reports").fetchone()[0],3)
            self.assertFalse(list(store.search(db,"ip","")))

    def test_import_both_sources(self):
        import collector
        import backend
        with patch.object(store.storage,"DATA",self.root),patch.object(collector,"DB",self.root/"feed.db"),patch.object(store.storage,"remote",return_value=False):
            collector.collect([json.dumps(self.rows[0])],collector.DB)
            backend.save_batch("example.invalid","d",[normalize(json.dumps(self.rows[1]))])
            with store.database() as db:
                for _ in range(2):
                    store.pull(db,"live_events")
                    store.pull(db,"site_batches")
                self.assertEqual({r["origin"] for r in store.search(db,"ip","")},{"collector","site/example.invalid"})

    def critical_case(self):
        self.rows = self.rows[:4] + [dict(self.rows[3], event_id="export", source="cloud",
                      action="export", timestamp="2026-10-10T09:03:00Z", records=800)]
        self.feed()
        with store.database() as db:
            worker.process(db)
        result = self.call("/alerts?priority=Critical").json()
        self.assertEqual(len(result), 1)
        return result[0]

    def test_late_first_failure(self):
        original = self.rows[:4]
        timestamps = ("09:04:01","09:04:02","09:04:03","09:09:01")
        for row, stamp in zip(original, timestamps):
            row["timestamp"] = "2026-10-10T"+stamp+"Z"
        self.rows = original[1:]+[dict(original[3], event_id="late", source="cloud",
                                  timestamp="2026-10-10T09:14:01Z", action="export")]
        self.feed()
        with store.database() as db:
            worker.process(db)
        self.assertEqual(self.call("/alerts?priority=Critical").json(), [])
        self.rows = original[:1]
        self.feed()
        with store.database() as db:
            worker.process(db)
        self.assertEqual(len(self.call("/alerts?priority=Critical").json()), 1)

    def test_due_and_source_health(self):
        case = self.critical_case()
        with store.database() as db:
            store.put(db, "last_input/agent/agent", case["created"])
        with patch.dict(os.environ, WLA_QUIET_MINUTES="2", WLA_REVIEW_CRITICAL="2"):
            with patch("ops_api.time.time", return_value=case["created"]+119):
                self.assertEqual(self.call("/alerts?late=true&priority=Critical").json(), [])
            with patch("ops_api.time.time", return_value=case["created"]+120):
                self.assertEqual(self.call("/summary").json()["quiet_count"], 1)
                self.assertNotIn("quiet_count", self.call("/summary","viewer").json())
                due = self.call("/alerts?late=true").json()
                self.assertEqual(self.call("/summary").json()["overdue"], len(due))
                self.assertIn(case["id"], [r["id"] for r in due if r["late"]])
                self.assertEqual(self.call("/alerts?priority=unknown").status_code, 422)

    def test_review_conflict_and_history(self):
        case = self.critical_case()
        url = "/incident/"+str(case["id"])
        body = dict(status="Investigating", revision=case["revision"], owner="soc", note="sensitive")
        self.assertEqual(self.call(url, "analyst", body).status_code, 200)
        self.assertEqual(self.call(url, "admin", dict(body,status="Resolved")).status_code, 409)
        self.assertEqual(self.call(url+"/report/pdf?revision=0").status_code, 409)
        self.assertEqual(self.call(url+"/timeline","viewer").status_code, 403)
        self.assertEqual(self.call(url+"/timeline","agent").status_code, 403)
        result = self.call(url+"/timeline","analyst").json()
        self.assertEqual(result["total"], 5)
        self.assertEqual(result["events"][-1]["action"], "export")
        self.assertEqual([r["actor"] for r in result["reviews"]], ["analyst"])
        self.assertNotIn("sensitive", str(result["reviews"]))
        self.assertEqual(self.call("/alerts?status=Open&priority=Critical").json(), [])
        with store.database() as db:
            db.execute("UPDATE events SET payload='{}' WHERE id=1")
        self.assertEqual(self.call(url+"/timeline").status_code, 409)

    def test_review_retention(self):
        case = self.critical_case()
        self.call("/incident/"+str(case["id"]), "analyst", dict(status="Resolved",owner="",note=""))
        with store.database() as db:
            db.execute("DELETE FROM outbox")
            worker.maintain(db, datetime.now(timezone.utc)+timedelta(days=32))
            self.assertEqual(db.execute("SELECT count(*) FROM reviews").fetchone()[0], 0)

    def test_account_chain(self):
        rows = [normalize(json.dumps(r)) for r in self.rows[:4]]
        action = dict(rows[-1], source="cloud", action="export", timestamp="2026-10-10T09:06:30+00:00")
        def chains(events, **policy):
            return [f for f in rules.evaluate(events, dict(rules.DEFAULT, **policy))
                    if f["rule"] == "Failed sign-ins to sensitive activity"]
        hit, = chains([action]+rows)
        self.assertEqual((hit["priority"], hit["entity"]), ("Critical", "user-17"))
        for wrong in (dict(action, account="other"), dict(action, timestamp=rows[-1]["timestamp"]),
                      dict(action, timestamp="2026-10-10T09:06:30.001Z")):
            self.assertFalse(chains(rows+[wrong]))
        self.assertFalse(chains([rows[0]]*3+rows[-1:]+[action]))
        self.assertFalse(chains(rows+[action], disabled=["Success after failures"]))
        self.assertFalse(chains(rows+[action], thresholds={"Success after failures":4}))

    def test_rules(self):
        self.assertEqual(len(rules.NAMES),40)
        config = dict(rules.DEFAULT,sigma="title: Login\nlogsource: {product: wla}\ndetection:\n  selection: {action: success}\n  condition: selection",
                      indicators=["example.invalid"],disabled=["Success after failures"])
        rows = [normalize(json.dumps(r)) for r in self.rows[:4]]
        rows.append(dict(rows[-1],source="cloud",action="role_change",resource="example.invalid"))
        names = {f["rule"] for f in rules.evaluate(rows,config)}
        self.assertTrue({"Sign-in then sensitive operation","Watchlist match","Sigma / Login"}<=names)
        self.assertNotIn("Success after failures",names)
        for bad in (dict(indicators=["127.0.0.1"]),dict(thresholds={"bad":5}),dict(sigma=config["sigma"].replace("success","'s*'"))):
            with self.assertRaises(ValueError):
                rules.validate(dict(config,**bad))
        burst = [dict(rows[0],asset="web",device="pc",timestamp=f"2026-01-01T00:0{m}:{s:02d}+00:00")
                 for m in range(6) for s in range(1 if m<5 else 22)]
        self.assertEqual(len([f for f in rules.evaluate(burst,rules.DEFAULT) if f["rule"].startswith("Volume spike")]),3)

    def test_cloud_retry(self):
        now = datetime.now(timezone.utc)
        with store.database() as db, patch("ops_cloud.pages",return_value=[[login("Success"),{}]]):
            self.assertEqual(ops_cloud.sync(db,"aws","test",now),(1,1))
            self.assertEqual(ops_cloud.sync(db,"aws","test",now),(0,1))
            self.assertNotIn("private-input",str(list(store.search(db,"ip",""))))

    def test_minimal_delivery(self):
        with patch("httpx.post") as send:
            worker.deliver("WEBHOOK",1)
            self.assertFalse(send.call_args.kwargs["follow_redirects"])
            self.assertNotIn("user-17",str(send.call_args))
