"""Independent threshold examples and near misses for all 24 new checks."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from streamlit.testing.v1 import AppTest

import large
import storage
from analyzer import detect
from behavior import POLICY
from events import frame,normalize
from scenarios import identity_case
from incident import linked, enrich, csv_bytes


def examples():
    def row(i, source="auth",action="success",**kwargs):
        stamp = datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=i)
        return dict(dict(timestamp=stamp.isoformat(),ip="192.0.2.10",account="demo",
                         source=source,action=action,asset="test"),**kwargs)
    yield 17,[row(i,action="failure",account=f"a{i}",ip=f"192.0.2.{i+1}") for i in range(8)]
    yield 18,[row(i,action="failure",account=f"a{i}") for i in range(5)]+[row(6,account="a1")]
    yield 19,[row(i,country="IN") for i in range(5)]+[row(6,country="US")]
    yield 20,[row(0,geo="19,73"),row(3500,geo="41,-74")]
    yield 21,[row(i,action="mfa") for i in range(4)]
    yield 22,[row(0),row(31*86400)]
    yield 23,[row(i,device="first") for i in range(3)]+[row(4,device="second",privileged=True)]
    yield 24,[row(0,action="reset"),row(1,ip="192.0.2.1")]
    for i,action in enumerate(("sqli","xss","traversal","upload"),25):
        yield i,[row(0,"waf",action)]
    yield 29,[row(1,"cloud","sensitive_read")]
    yield 30,[row(i,"access","request",status=404,url=f"/p{i}") for i in range(20)]
    yield 31,[row(i/1000,"access","request",status=200,url="/") for i in range(120)]
    yield 32,[row(i,"access","request",status=s,url="/admin") for i,s in enumerate((403,403,403,200))]
    yield 33,[row(i,device=f"unit{i}",session_id="s",ip=f"192.0.2.{i+1}") for i in range(2)]
    yield 34,[row(i*60,"api","request") for i in range(5)]+[row(300+i,"api","request") for i in range(20)]
    yield 35,[row(i,"api","invalid_token") for i in range(5)]
    yield 36,[row(i,"api","denied",resource=f"obj{i}") for i in range(5)]
    yield 37,[row(i,"api","download",size=200) for i in range(5)]+[row(6,"api","download",size=12000000)]
    yield 38,[row(1,"cloud","export",records=10000)]
    yield 39,[row(i) for i in range(8)]+[row(36000)]
    yield 40,[row(0),row(1,"cloud","role_change"),row(2,"cloud","export")]


class BehaviorTests(unittest.TestCase):
    def test_new_rules(self):
        self.assertEqual({n for n,_ in examples()},set(POLICY))
        for number,rows in examples():
            with self.subTest(rule=number):
                name=POLICY[number][0]
                records=[normalize(json.dumps(row)) for row in rows]
                self.assertIn(name,detect(frame(records)).rule.values)
                self.assertNotIn(name,detect(frame(records[:-1])).rule.values)
                with TemporaryDirectory() as tmp:
                    path=Path(tmp)/"events.jsonl"
                    path.write_text("\n".join(map(json.dumps,reversed(rows))),encoding="utf8")
                    target,_=large.analyze(path,Path(tmp),batch=3)
                    with closing(storage.open_scan(target)) as db:
                        hits=[json.loads(r[0]) for r in db.execute("SELECT detail FROM findings")]
                        alert=next(h for h in hits if h["rule"]==name)
                        pages=[large.evidence(db,alert,pos) for pos in range(0,alert["events"],100)]
                        self.assertEqual([row[0] for page in pages for row in page],alert["lines"])

    def test_public_preview(self):
        script = Path("web/demo/demo.js").read_text("utf8")+"""
const {rows,policy}=JSON.parse(require('fs').readFileSync(0,"utf8"));
console.log(JSON.stringify(rows.map((_,i)=>identityPreview(rows.slice(0,i+1),policy,5)
  .map(a=>[a.rule,a.score,a.risk]))));
"""
        df = identity_case()
        data = dict(rows=json.loads(df.to_json(orient="records",date_format="iso")),policy=POLICY)
        found = json.loads(subprocess.check_output(["node","-e",script],text=True,input=json.dumps(data)))
        for i,row in enumerate(found):
            self.assertEqual(sorted(row),sorted(detect(df.iloc[:i+1])[["rule","score","risk"]].values.tolist()))

    def test_schema(self):
        row=next(examples())[1][0]
        for source,action in (("windows","failure"),("linux","failure"),("dns","blocked"),
                              ("identity","mfa"),("gateway","invalid_token")):
            data=dict(row,source=source,action=action,password="secret",token="secret")
            if source=="windows":
                data.update(event_code=4625,action="success")
            event=normalize(json.dumps(data))
            self.assertEqual(event["action"],action)
            self.assertNotIn("secret",str(event))

    def test_incident(self):
        rows=identity_case()
        results=detect(rows).to_dict("records")
        self.assertEqual(len(results),3)
        alert=next(a for a in results if a["rule"]==POLICY[40][0])
        report=dict(finding=alert,incident={"status":"Open"},context=[{"account":"=demo"}])
        timeline=linked(alert,results)
        self.assertEqual(len(timeline),2)
        enrich(report,timeline)
        self.assertEqual(len(report["evidence_sha256"]),64)
        self.assertIn(b"'=demo",csv_bytes(report["context"]))

    def test_ui_history(self):
        with TemporaryDirectory() as tmp,patch.object(storage,"DATA",Path(tmp)):
            app=AppTest.from_file("../app.py",default_timeout=45).run()
            app.selectbox(key="area").set_value("Demonstration").run()
            app.radio(key="workspace").set_value("SOC Simulation").run()
            app.selectbox(key="exercise_choice").set_value("Identity to export").run()
            self.assertFalse(app.exception)
            self.assertEqual(app.metric[-1].value,"3")
            app.text_area[0].set_value("Review MFA").run()
            next(b for b in app.button if b.label=="Save review").click().run()
            self.assertFalse(app.exception)
            self.assertEqual(app.table[-1].value.notes.tolist(),["Review MFA"])
