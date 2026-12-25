import json
import shutil
import subprocess
import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest
from analyzer import RULES, detect
from events import frame, normalize
from triage import mask, risk
from scenarios import generate
from case_report import pdf


class ReleaseTests(unittest.TestCase):
    def test_privacy_and_risk(self):
        df = generate("Cross-account review")
        aliases = mask(df)
        self.assertNotIn("192.0.2.", aliases.to_json())
        self.assertNotIn("demo-", aliases.to_json())
        self.assertEqual(aliases.account.nunique(), 5)
        self.assertEqual(len(detect(df.iloc[:-1])), 0)
        f = detect(aliases).iloc[0]
        self.assertEqual((f.technique, f.risk), ("T1110.003", 70))
        self.assertEqual(risk("High", 900, 1, 10), 100)
        self.assertEqual(len(RULES),16)

    def test_review(self):
        app = AppTest.from_file("app.py", default_timeout=30).run()
        app.selectbox(key="area").set_value("Demonstration").run()
        app.radio(key="workspace").set_value("SOC Simulation").run()
        status = next(w for w in app.selectbox if w.label=="Status")
        status.set_value("Investigating").run()
        app.text_area[0].set_value("Check MFA").run()
        self.assertFalse(app.exception)
        self.assertEqual(next(iter(app.session_state["desk-Demonstration"]["reviews"].values()))["notes"],"Check MFA")
        self.assertEqual(next(iter(app.session_state["desk-Demonstration"]["reviews"].values()))["status"],"Investigating")

    def test_pdf(self):
        f = detect(generate("Cross-account review")).iloc[0].to_dict()
        result = pdf(dict(source="Training", window_minutes=5, finding=f, context=[],
                          incident=dict(status="Open", owner="SOC", notes="(review) "*60)))
        self.assertTrue(result.startswith(b"%PDF-") and result.rstrip().endswith(b"%%EOF"))

    @unittest.skipUnless(shutil.which("node"), "Node required")
    def test_browser(self):
        rows=[]
        for status,n in [(404,12),(429,4),(408,5),(413,3),(405,4),(502,4),(400,8)]:
            for i in range(n):
                rows.append(normalize(json.dumps(dict(timestamp="2026-01-01T00:00:00Z",
                    source="access",ip="192.0.2.5",status=status,url="/a"+str(i if status==404 else 0)))))
        rows+=json.loads(generate("Cross-account review").to_json(orient="records",date_format="iso"))
        df=frame(rows)
        found=detect(df)
        self.assertTrue(set(r[0] for r in RULES[8:])<=set(found.rule))
        script="\n".join(Path(n).read_text("utf8") for n in ["desk.js","preview.js","demo.js"])+r"""
const assert=require("node:assert/strict");
const {rows,rules}=JSON.parse(require("fs").readFileSync(0,"utf8"));
const safe=readAccess(JSON.stringify({...rows[0],token:"private",url:"/ok?token=private"}));
assert.equal(safe.rows[0].url,"/ok");
assert.ok(!JSON.stringify(aliases(safe.rows)).includes("private"));
assert.ok(!JSON.stringify(aliases(safe.rows)).includes("192.0.2."));
assert.equal(readAccess('{"ip":"x"}').skipped,1);
assert.equal(readAccess("x".repeat(8193)).skipped,1);
const example=JSON.stringify(rows[0])+"\n";
assert.equal(readAccess(example.repeat(1000)).rows.length,1000);
assert.throws(()=>readAccess(example.repeat(1001)),/1,000/);
assert.equal(readAccess("\n".repeat(5000)).rows.length,0);
assert.throws(()=>readAccess("\n".repeat(5000)+"bad"),/5,000/);
global.Option=class {};
global.location={hash:"#custom"};
const controls={};
const el=id=>controls[id]??={add(){},setAttribute(){}};
let loaded;
intake(el,rows,{},data=>{loaded=data});
(async()=>{
 const file={name:"sample.jsonl",size:1048577,arrayBuffer:async()=>Buffer.from(example)};
 el("file").files=[file];
 el("file").onchange();
 assert.equal(loaded.length,0);
 await el("analyzeFile").onclick();
 assert.match(el("message").textContent,/1 MiB/);
 assert.equal(loaded.length,0);
 file.size=1048576;
 el("file").onchange();
 await el("analyzeFile").onclick();
 assert.equal(loaded.length,1);
 el("forget").onclick();
 assert.equal(loaded.length,0);
})().catch(error=>{console.error(error);process.exitCode=1});
const f=analyze(rows,rules,5,{});
const pdf=casePDF({source:"test",window_minutes:5,finding:{...f[0],next_check:"Review"},
 incident:{owner:"SOC",status:"Open",notes:"test ) endstream"},context:rows});
assert.ok(pdf.startsWith("%PDF") && pdf.endsWith("%%EOF\n"));
assert.equal(pdf.indexOf("xref\n"),Number(pdf.split("startxref\n")[1].split("\n")[0]));
console.log(JSON.stringify(f.map(a=>[a.rule,a.score,a.risk])));
"""
        actual=subprocess.check_output(["node","-e",script],input=json.dumps(dict(
            rows=json.loads(df.to_json(orient="records",date_format="iso")),rules=RULES)),text=True)
        self.assertEqual(json.loads(actual),found[["rule","score","risk"]].values.tolist())
