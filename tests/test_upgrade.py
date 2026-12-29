import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tests import dashboard_test

from analyzer import RULES, context, detect
from tools.build_demo import sample
from collector import collect, recent
from events import parse_log_line
from parser import parse_log_file


class UpgradeTests(unittest.TestCase):
    def test_mixed(self):
        df = sample()
        findings = detect(df)
        self.assertEqual(len(df), 34)
        self.assertEqual(set(findings.rule), {r[0] for r in RULES[:8]})
        alert = findings.iloc[0]
        self.assertEqual((alert.entity, alert.events, alert.ips), ("user-17", 4, 2))
        linked = context(df, alert, 5)
        self.assertEqual(set(linked.source), {"auth", "app", "access"})
        self.assertEqual(set(linked.account), {"user-17"})

    def test_evidence_labels(self):
        app = dashboard_test(self).run()
        app.selectbox(key="area").set_value("Demonstration").run()
        app.radio(key="workspace").set_value("SOC Simulation").run()
        self.assertNotIn("Live monitoring",app.radio(key="workspace").options)
        rows = app.dataframe[1].value
        self.assertEqual(rows.evidence.value_counts().to_dict(), {"Match": 4, "Context": 6})
        self.assertEqual(rows[rows.evidence == "Match"].action.tolist(), ["failure"]*3 + ["success"])

    def test_live_range_excludes_stale_events(self):
        from datetime import datetime, timezone, timedelta
        from events import frame
        old = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        with patch("collector.recent", return_value=frame([dict(timestamp=old, ip="192.0.2.1",
                source="access", status=200, url="/", account="", session_id="",
                method="GET", action="request", size=0, protocol="")])):
            app = dashboard_test(self).run()
            app.selectbox(key="area").set_value("Operational").run()
            app.radio(key="workspace").set_value("Live monitoring").run()
            next(w for w in app.selectbox if w.label=="Data source").set_value("Log Collector").run()
            next(s for s in app.selectbox if s.label=="Event time range").set_value(5).run()
            self.assertFalse(app.exception)
            self.assertIn("No events in this time range", app.info[0].value)

    def test_settings(self):
        df = sample()
        self.assertNotIn("Success after failures", detect(df, 1).rule.values)
        self.assertTrue(detect(df, thresholds={r[0]: 20 for r in RULES}).empty)
        with self.assertRaises(ValueError):
            detect(df, 0)

    def test_sequence_isolation(self):
        auth = sample().query("source == 'auth'").copy()
        auth.loc[auth.action == "success", "account"] = "someone-else"
        self.assertNotIn("Success after failures", detect(auth).rule.values)
        auth["account"] = "user-17"
        auth.iloc[1, auth.columns.get_loc("action")] = "success"
        self.assertNotIn("Success after failures", detect(auth).rule.values)
        auth["session_id"] = ""
        self.assertNotIn("Session IP changes", detect(auth).rule.values)

    def test_stream(self):
        lines = Path("samples/sample.jsonl").read_text().splitlines()
        with TemporaryDirectory() as folder:
            db = Path(folder) / "events.sqlite3"

            def stream():
                yield lines[0]
                self.assertEqual(len(recent(db)), 1)
                yield "not a log"
                yield from lines[1:]

            from contextlib import redirect_stderr
            from io import StringIO
            with redirect_stderr(StringIO()) as errors:
                self.assertEqual(collect(stream(), db), (14, 1))
            self.assertEqual(errors.getvalue().strip(), "Skipped line 2")
            self.assertEqual(len(recent(db)), 14)
            self.assertEqual(len(detect(recent(db))), 6)

    def test_privacy_and_validation(self):
        item = json.loads(Path("samples/sample.jsonl").read_text().splitlines()[-1])
        item.update(url="/ok?key=secret", password="secret", cookie="secret")
        self.assertNotIn("secret", str(parse_log_line(json.dumps(item))))
        for changes in [dict(timestamp="2026-01-01"), dict(status=600),
                        dict(source="unknown"), dict(session_id=[]), dict(ip="bad")]:
            self.assertIsNone(parse_log_line(json.dumps(item | changes)))

    def test_dashboard_modes(self):
        app = dashboard_test(self).run()
        app.selectbox(key="area").set_value("Demonstration").run()
        app.radio(key="workspace").set_value("SOC Simulation").run()
        app.selectbox(key="exercise_choice").set_value("Mixed sample").run()
        self.assertFalse(app.exception)
        self.assertEqual(len(app.dataframe[0].value), 8)
        app.slider[0].set_value(1).run()
        self.assertNotIn("Success after failures", app.dataframe[0].value.rule.values)
        with patch("collector.recent", return_value=parse_log_file("samples/sample.jsonl")):
            app.selectbox(key="area").set_value("Operational").run()
            app.radio(key="workspace").set_value("Live monitoring").run()
            next(w for w in app.selectbox if w.label=="Data source").set_value("Log Collector").run()
            self.assertFalse(app.exception)
            self.assertEqual(int(app.metric[0].value), 3)

    @unittest.skipUnless(shutil.which("node"), "Node.js required for browser engine parity")
    def test_demo_parity(self):
        df = sample()
        cases = [(i, 5, {}) for i in range(1, len(df)+1)] + [
            (34, 1, {"Repeated denials": 2}), (34, 10, {"Session IP changes": 3})]
        script = Path("web/demo/demo.js").read_text(encoding="utf8") + """
const {rules,events,cases}=JSON.parse(require('fs').readFileSync(0,'utf8'));
console.log(JSON.stringify(cases.map(([n,m,l])=>analyze(events.slice(0,n),rules,m,l)
  .map(a=>[a.rule,a.entity,a.events,a.score,a.start,a.end]))));
"""
        data = dict(rules=RULES, events=json.loads(df.to_json(orient="records", date_format="iso")),
                    cases=cases)
        actual = json.loads(subprocess.check_output(["node", "-e", script],
                            input=json.dumps(data), text=True, encoding="utf8"))
        for (n, minutes, limits), result in zip(cases, actual):
            found = detect(df.iloc[:n], minutes, limits)
            expected = found[["rule","entity","events","score","start","end"]]
            self.assertEqual(result, json.loads(expected.to_json(orient="values", date_format="iso")))
