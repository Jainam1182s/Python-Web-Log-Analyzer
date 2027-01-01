import json
import shutil
import tempfile
import subprocess
import unittest
from pathlib import Path

from tests import dashboard_test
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
        app = dashboard_test(self).run()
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
        script="\n".join(Path(n).read_text("utf8") for n in ["web/demo/desk.js","web/demo/lab.js","web/demo/demo.js"])+r"""
const assert=require("node:assert/strict");
const {rows,rules}=JSON.parse(require("fs").readFileSync(0,"utf8"));
const chain=["failure","failure","failure","success","export"].map((action,i)=>({
  timestamp:new Date(i*10000).toISOString(),action,account:"demo"}));
assert.ok(chainPreview(chain,3));
assert.ok(!chainPreview(chain.slice(0,4),3));
assert.ok(!chainPreview(chain,4));
assert.ok(!chainPreview([...chain.slice(0,4),{...chain[4],account:"other"}],3));
const masked=aliases(rows);
assert.notEqual(masked[0].ip,rows[0].ip);
assert.notEqual(masked[0].url,rows[0].url);
assert.equal(masked[0].ip,masked[1].ip);
global.Option=class {};
global.location={hash:"#custom"};
const controls={};
const el=id=>controls[id]??={add(){},setAttribute(){},focus(){},scrollIntoView(){}};
let loaded;
el("mask").checked=true;
intake(el,rows,{},data=>{loaded=data});
assert.deepEqual(loaded,masked);
el("mask").checked=false;
el("mask").onchange();
assert.deepEqual(loaded,rows);
el("sample").value="web";
el("sample").onchange();
assert.deepEqual(loaded,rows.filter(row=>row.source==="access"));
assert.ok(!("file" in controls) && !("analyzeFile" in controls));
const f=analyze(rows,rules,5,{});
const pdf=casePDF({source:"test",window_minutes:5,finding:{...f[0],next_check:"Review"},
 incident:{owner:"SOC",status:"Open",notes:"test ) endstream"},context:rows});
const csv=caseCSV({source:"Exercise",finding:f[0],incident:{notes:' =1+1,"test"',owner:"@demo"},
 context:[{timestamp:"2026-01-02",evidence:"Context"},{timestamp:"2026-01-01",evidence:"Match"}]});
assert.ok(csv.includes("Synthetic training") && csv.includes("'@demo") && csv.includes("' =1+1,") && csv.includes('""test""'));
assert.ok(csv.indexOf('"Match"')<csv.indexOf('"Context"'));
assert.ok(pdf.startsWith("%PDF") && pdf.endsWith("%%EOF\n"));
assert.equal(pdf.indexOf("xref\n"),Number(pdf.split("startxref\n")[1].split("\n")[0]));
console.log(JSON.stringify(f.map(a=>[a.rule,a.score,a.risk])));
"""
        # Avoid the Windows command line length limit as the browser client grows.
        with tempfile.TemporaryDirectory() as temp:
            test = Path(temp)/"browser.cjs"
            test.write_text(script, encoding="utf8")
            actual=subprocess.check_output(["node",str(test)],input=json.dumps(dict(
                rows=json.loads(df.to_json(orient="records",date_format="iso")),rules=RULES)),text=True)
        self.assertEqual(json.loads(actual),found[["rule","score","risk"]].values.tolist())
