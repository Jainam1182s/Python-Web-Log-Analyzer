"""Synthetic clock and access checks for optional analytics."""
import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from events import normalize
import operations
import ops_access
import ops_analytics as engine
import ops_api
import ops_reports
import ops_store as store


class Analytics(unittest.TestCase):
    now = 1800000000

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store,"ROOT",root))
        self.keys = {r:secrets.token_hex(32) for r in ("admin","analyst","viewer","agent")}
        users = {ops_access.digest(k):[r,r] for r,k in self.keys.items()}
        self.enterContext(patch.dict(os.environ,WLA_EVIDENCE_KEY=secrets.token_hex(32),
                                      WLA_USERS=json.dumps(users),WLA_IMPORT_LOCAL="0"))
        self.db = self.enterContext(store.database())
        self.api = self.enterContext(TestClient(ops_api.app))
        self.seq = 0

    def call(self,route,role,body=None):
        return self.api.request("POST" if body is not None else "GET",route,json=body,
                                headers={"Authorization":"Bearer "+self.keys[role]})

    def add(self,received,count=1,source="auth",action="failure",lag=0,origin="agent/shop",**extra):
        for _ in range(count):
            self.seq += 1
            event = dict(source=source,action=action,timestamp=engine.stamp(received-lag),account="alex",
                         ip="192.0.2.4",event_id=str(self.seq),**extra)
            with patch("ops_store.time.time",return_value=received):
                store.ingest(self.db,origin,[(self.seq,normalize(json.dumps(event),track_id=True))])

    def test_scheduled_bounds_suppression_and_integrity(self):
        cfg = engine.Settings(scheduled="Failed sign-ins",minimum=2,lookback=30)
        self.add(self.now-301)
        self.add(self.now-300)
        self.add(self.now-305,origin="agent/other")
        store.put(self.db,"analytics",cfg.model_dump())
        self.assertFalse(list(engine.run(self.db,self.now)))
        found = list(engine.run(self.db,self.now+300))
        self.assertEqual([f["events"] for f in found],[2])
        self.add(self.now+1)
        self.assertFalse(list(engine.run(self.db,self.now+600)))
        self.db.execute("UPDATE events SET mac='wrong'")
        with self.assertRaises(ValueError):
            list(engine.scheduled(self.db,cfg,self.now+700))

    def test_arrival_windows_late_data_overflow_and_resume(self):
        store.put(self.db,"analytics",dict(nrt=True))
        self.add(self.now-180,32,action="success",privileged=True,lag=3600)
        self.add(self.now-121,action="success",privileged=True,lag=43200)
        self.add(self.now-120,action="success",privileged=True)
        found = list(engine.run(self.db,self.now))
        self.assertEqual(len(found),30)
        self.assertEqual(found[-1]["events"],3)
        self.assertEqual(sum(f["events"] for f in found),32)
        self.assertFalse(list(engine.run(self.db,self.now)))
        self.assertEqual(len(list(engine.run(self.db,self.now+180))),1)

    def test_spike_flighting_and_fusion(self):
        for mode in ["Flighting","Production"]:
            origin = "agent/"+mode
            cfg = engine.Settings(anomaly=mode,nrt=True)
            for i in range(6):
                end = self.now + i*60
                self.add(end-5,25 if i==5 else 2,"access","request",origin=origin,status=200,url="/")
                self.assertFalse(list(engine.minute(self.db,cfg,end)))
            self.add(end+10,source="cloud",action="role_change",origin=origin)
            self.assertEqual(len(list(engine.minute(self.db,cfg,end+60))),1)
            # Move to a separate window before the next exercise.
            self.now += 7200
            self.assertEqual(len(list(engine.correlate(self.db,0))),int(mode=="Production"))
        self.db.commit()
        self.assertEqual(self.call("/analytics/signals","viewer").status_code,403)
        self.assertEqual(len(self.call("/analytics/signals","analyst").json()),2)

    def test_scheduled_fusion_reports_and_no_replay(self):
        self.add(self.now-360,6)
        self.add(self.now-159,source="cloud",action="role_change")
        store.put(self.db,"analytics",dict(scheduled="Failed sign-ins",nrt=True))
        self.db.commit()
        with patch("operations.time.time",return_value=self.now), patch("operations.notify"):
            operations.tick(self.db)
            operations.tick(self.db)
        for family in ("Scheduled","NRT","Fusion"):
            cases = self.db.execute("SELECT * FROM alerts WHERE rule LIKE ?",(family+"%",)).fetchall()
            self.assertEqual(len(cases),1)
            case = cases[0]
            evidence = ops_reports.evidence(self.db,case)
            self.assertEqual(len(evidence[0]),json.loads(case["detail"])["events"])
            for kind in ("pdf","csv"):
                self.assertGreater(len(ops_reports.render(case,evidence,kind)),100)

    def test_access_and_forwarding(self):
        route = "/ingest/security"
        alert = dict(id="test-1",title="Web alert",severity="high",ip="192.0.2.1",
                     createdDateTime=engine.stamp(self.now))
        self.assertEqual(self.call(route,"agent",alert).status_code,403)
        for role in ("viewer","analyst","agent"):
            self.assertEqual(self.call("/analytics",role,{}).status_code,403)
        for config in (dict(frequency=4),dict(lookback=20161),dict(frequency=20),dict(sql="bad")):
            self.assertEqual(self.call("/analytics","admin",config).status_code,422)
        cfg = dict(sender="agent",contains="web")
        self.assertEqual(self.call("/analytics","admin",cfg).status_code,200)
        self.assertEqual(self.call(route,"admin",alert).status_code,403)
        self.assertEqual(self.call(route,"agent",dict(alert,ip="bad")).status_code,422)
        for edit in (dict(severity="low"),dict(title="Other")):
            self.assertTrue(self.call(route,"agent",dict(alert,**edit)).json()["filtered"])
        self.assertEqual(self.call(route,"agent",alert).json(),{"accepted":1})
        self.assertEqual(self.call(route,"agent",alert).json(),{"duplicate":True})
        operations.process(self.db)
        case = self.db.execute("SELECT * FROM alerts").fetchone()
        self.assertEqual(case["priority"],"High")
        self.assertEqual(ops_reports.evidence(self.db,case)[0][0]["source"],"security")

    def test_external_engines(self):
        self.call("/analytics","admin",dict(sender="agent"))
        alert=dict(id="one",title="Synthetic web alert",severity="high",ip="192.0.2.1",
                   createdDateTime=engine.stamp(self.now))
        for name in ("Suricata","Snort","YARA","osquery","KQL","SPL","Sigma"):
            body=dict(alert,engine=name)
            self.assertEqual(self.call("/ingest/security","agent",body).json(),{"accepted":1})
            self.assertEqual(self.call("/ingest/security","agent",body).json(),{"duplicate":True})
            case=self.db.execute("SELECT * FROM alerts WHERE rule=?",(name+" / Forwarded web alert",)).fetchone()
            self.assertEqual(len(ops_reports.evidence(self.db,case)[0]),1)
        self.assertEqual(self.call("/ingest/security","agent",dict(alert,engine="other")).status_code,422)

    def test_http_and_hash_reports(self):
        self.add(self.now,5,"access","request",status=429,url="/shop")
        self.add(self.now,source="waf",action="upload",resource="a"*64)
        import ops_rules
        store.put(self.db,"policy",dict(ops_rules.DEFAULT,indicators=["sha256:"+"a"*64]))
        operations.process(self.db)
        for rule,n in (("Repeated HTTP rate limits",5),("SHA-256 watchlist match",1)):
            case=self.db.execute("SELECT * FROM alerts WHERE rule=?",(rule,)).fetchone()
            evidence=ops_reports.evidence(self.db,case)
            self.assertEqual(len(evidence[0]),n)
            for fmt in ("pdf","csv"):
                self.assertGreater(len(ops_reports.render(case,evidence,fmt)),100)
