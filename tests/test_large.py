import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from io import BytesIO
from tempfile import TemporaryDirectory
from unittest.mock import patch

from streamlit.testing.v1 import AppTest
import large
from analyzer import detect, prepare_events, RULES
from collector import collect, recent
from events import frame
from tests.test_accuracy import examples


class LargeTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.path = self.folder/"input.jsonl"

    def test_boundary_and_rejections(self):
        large.synthetic(self.path, 30000)
        progress = []
        path, s = large.analyze(self.path, self.folder, progress=lambda p,t: progress.append(p))
        self.assertEqual(progress, sorted(progress))
        self.assertEqual(progress[-1], 1)
        self.assertEqual((s["valid"],s["duplicates"],s["rejected"],s["oversized"],s["findings"]),
                         (30000,1,2,1,2))
        with closing(sqlite3.connect(path)) as db:
            item = json.loads(db.execute("SELECT detail FROM findings ORDER BY rank LIMIT 1").fetchone()[0])
            self.assertEqual(item["rule"], "Success after failures")
            self.assertEqual([r[0] for r in large.evidence(db,item)], [4999,5000,5001,5002])
            self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 30000)

    def test_rule_parity_out_of_order(self):
        rows = [row for _,_,items,note in examples() if note=="threshold" for row in items][::-1]
        self.path.write_text("\n".join(map(json.dumps,rows)),encoding="utf8")
        for enabled in (True,False):
            expected = detect(prepare_events(frame(rows),enabled)[0],varied_paths=enabled)
            self.assertEqual(set(expected.rule), {r[0] for r in RULES} | {'Possible credential stuffing'})
            path,_ = large.analyze(self.path,self.folder,dedup=enabled,varied=enabled,batch=3)
            with closing(sqlite3.connect(path)) as db:
                result = [json.loads(x[0]) for x in db.execute("SELECT detail FROM findings")]
                for item in result:
                    self.assertEqual(len(large.evidence(db,item)), item["events"])
            keys = ("rule","entity","events","score","risk")
            def compare(items):
                return sorted(tuple(row[k] for k in keys) for row in items)
            self.assertEqual(compare(result), compare(expected.to_dict("records")))

    def test_ids_retention_and_long_line(self):
        row = next(examples())[2][0]
        lines = [json.dumps(dict(row,event_id=i)) for i in ("a","b","a")]
        self.path.write_bytes(("\n".join(lines)+"\n"+"x"*300000+"\n"+lines[0]).encode())
        for dedup in (True,False):
            _, s = large.analyze(self.path,self.folder,dedup=dedup,batch=2)
            self.assertEqual((s["valid"],s["excluded_duplicates"],s["oversized"]),(4,2 if dedup else 0,1))
        live = self.folder/"live.sqlite3"
        collect(lines,live,batch=2,keep=2)
        large.retain(self.folder,1)
        self.assertEqual(len(large.completed(self.folder)),1)
        self.assertEqual(len(recent(live)),2)
        self.assertTrue(self.path.exists())

    def test_dashboard(self):
        self.path.write_bytes(Path("samples/sample.jsonl").read_bytes())
        with patch.object(large,"RUNS",self.folder), patch.object(large,"INBOX",self.folder):
            app = AppTest.from_file("../app.py", default_timeout=30).run()
            app.selectbox(key="area").set_value("Operational").run()
            app.radio(key="workspace").set_value("Log Analysis").run()
            next(w for w in app.selectbox if w.label=="Files in data/inbox").set_value(self.path.name).run()
            next(b for b in app.button if b.label=="Start analysis").click().run()
            self.assertFalse(app.exception)
            self.assertEqual([m.value for m in app.metric],["14","0","0","6"])
            self.assertNotIn("192.0.2.",app.dataframe[-1].value.to_json())

    def test_auto_routing(self):
        from large_ui import classify
        self.assertFalse(classify([BytesIO(b"x\n"*10000)])[0])
        self.assertTrue(classify([BytesIO(b"x\n"*10001)])[0])
        self.assertTrue(classify([BytesIO(b"x"*8193)])[0])
        self.assertTrue(classify([BytesIO(b"x"*2097153)])[0])
        sample = Path("samples/sample.jsonl").read_bytes().rstrip()
        uploads = [BytesIO(sample), BytesIO(sample+b"\n"+b"x"*65537)]
        with patch.object(large,"RUNS",self.folder), patch.object(large,"INBOX",self.folder), \
             patch("streamlit.delta_generator.DeltaGenerator.file_uploader",return_value=uploads):
            app = AppTest.from_file("../app.py",default_timeout=30).run()
            app.selectbox(key="area").set_value("Operational").run()
            app.radio(key="workspace").set_value("Log Analysis").run()
            self.assertFalse(app.metric)
            next(b for b in app.button if b.label=="Start analysis").click().run()
            self.assertFalse(app.exception)
            self.assertEqual([m.value for m in app.metric],["14","14","1","6"])
            self.assertEqual(len(large.completed(self.folder)),1)
            app.run()
            self.assertEqual(len(large.completed(self.folder)),1)

    def test_simulation_history(self):
        with patch.object(large,"RUNS",self.folder), patch.object(large,"INBOX",self.folder):
            large.synthetic(self.path,10000)
            large.analyze(self.path,demo=True)
            app = AppTest.from_file("../app.py",default_timeout=30).run()
            app.selectbox(key="area").set_value("Demonstration").run()
            app.radio(key="workspace").set_value("Large log lab").run()
            app.selectbox(key="exercise_choice").set_value("Saved batch exercises").run()
            self.assertFalse(app.exception)
            self.assertEqual(app.metric[0].value,"9,999")
            app.selectbox(key="area").set_value("Operational").run()
            app.radio(key="workspace").set_value("Log Analysis").run()
            self.assertFalse(app.metric)
            self.assertFalse(app.exception)

    def test_desktop_files(self):
        # One oversized line routes the selection to SQLite. No joining copy.
        first = self.folder/"part1.jsonl"
        base = dict(timestamp="2026-01-01T00:00:00Z", source="auth", ip="192.0.2.1",
                    account="unit")
        rows = [json.dumps(dict(base, event_id=str(i), action=action))
                for i,action in enumerate(["failure"]*3+["success"])]
        first.write_text("\n".join(rows[:2]), encoding="utf8")
        self.path.write_text("\n".join(rows[2:]+["x"*65537]), encoding="utf8")
        with patch.object(large,"RUNS",self.folder), patch.object(large,"INBOX",self.folder/"inbox"), \
             patch("large_ui.desktop_enabled",return_value=True), \
             patch("large_ui.choose_local",return_value=(first,self.path)), \
             patch("large_ui.combine",side_effect=AssertionError("Copied source")):
            app = AppTest.from_file("../app.py",default_timeout=30).run()
            app.selectbox(key="area").set_value("Operational").run()
            app.radio(key="workspace").set_value("Log Analysis").run()
            next(b for b in app.button if b.label=="Choose files on this computer").click().run()
            next(b for b in app.button if b.label=="Start analysis").click().run()
            self.assertFalse(app.exception)
            self.assertEqual([m.value for m in app.metric],["4","0","1","2"])
            self.assertEqual(app.dataframe[-1].value.line.tolist(),[1,2,3,4])
            next(b for b in app.button if b.label=="Clear selection").click().run()
            self.assertFalse(app.exception)
            self.assertFalse("local_paths" in app.session_state and app.session_state["local_paths"])

    def test_desktop_small(self):
        with patch.object(large,"RUNS",self.folder), patch.object(large,"INBOX",self.folder), \
             patch("large_ui.desktop_enabled",return_value=True), \
             patch("large_ui.choose_local",return_value=(Path("samples/sample.jsonl"),)):
            app = AppTest.from_file("../app.py",default_timeout=30).run()
            app.selectbox(key="area").set_value("Operational").run()
            app.radio(key="workspace").set_value("Log Analysis").run()
            next(b for b in app.button if b.label=="Choose files on this computer").click().run()
            next(b for b in app.button if b.label=="Start analysis").click().run()
            self.assertFalse(app.exception)
            self.assertEqual(app.metric[-1].value,"6")
            self.assertEqual(large.completed(self.folder),[])
