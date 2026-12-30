from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import urlopen

from tests import dashboard_test

from analyzer import detect
from collector import recent
from parser import parse_log_file
from scenarios import CASES, generate
from shop import Shop


class PlatformTests(unittest.TestCase):
    def test_local_shop(self):
        with TemporaryDirectory() as root:
            db = Path(root) / "shop.sqlite3"
            site = Shop(db)
            try:
                base = site.start()
                self.assertEqual(base, site.start())
                self.assertTrue(base.startswith("http://127.0.0.1:"))
                with urlopen(base + "pen.html?private=discard", timeout=5) as res:
                    self.assertEqual(res.status, 200)
                    self.assertIn(b"Studio pen", res.read())
                for _ in range(8):
                    with self.assertRaises(HTTPError) as exc:
                        urlopen(base + "private/unknown", timeout=5)
                    self.assertEqual(exc.exception.code, 404)
                    exc.exception.close()
                df = recent(db)
                self.assertEqual(len(df), 9)
                self.assertEqual(set(df.url), {"/pen.html", "/unknown"})
                self.assertNotIn("private", df.to_json())
                self.assertEqual(detect(df).rule.tolist(), ["Missing paths"])
            finally:
                site.stop()
            self.assertIsNone(site.url)
            self.assertEqual(len(recent(db)), 9)

    def test_exercises(self):
        expected = [set(), {"Account failures", "Success after failures", "Session IP changes"},
                    {"Application errors", "Server errors"}, {"Firewall denials"}, {"Missing paths"}, {"Failures across accounts"},
                    {"Missing paths", "Account failures"},
                    {"Account failures", "Success after failures", "Session IP changes"}]
        self.assertEqual(len(CASES), len(expected))
        for case, names in zip(CASES, expected):
            df = generate(case)
            self.assertEqual(set(detect(df).rule), names)
            exported = df.to_json(orient="records", lines=True, date_format="iso")
            reloaded = parse_log_file(BytesIO(exported.encode()))
            self.assertEqual(len(df), len(reloaded))
            self.assertEqual(set(detect(reloaded).rule), names)

    def test_simulation_and_custom(self):
        app = dashboard_test(self).run()
        app.selectbox(key="area").set_value("Demonstration").run()
        app.radio(key="workspace").set_value("SOC Simulation").run()
        app.selectbox(key="exercise_choice").set_value("Failed sign-ins to export").run()
        self.assertTrue(any("Critical correlation" in w.value for w in app.warning))
        app.selectbox(key="exercise_choice").set_value("Application errors").run()
        self.assertFalse(app.exception)
        self.assertEqual(app.metric[-1].value, "2")
        with patch("streamlit.delta_generator.DeltaGenerator.file_uploader",
                   return_value=[BytesIO(Path(f).read_bytes()) for f in ["samples/sample.log", "samples/sample.jsonl"]]):
            app.selectbox(key="area").set_value("Operational").run()
            app.radio(key="workspace").set_value("Log Analysis").run()
            next(b for b in app.button if b.label=="Start analysis").click().run()
            self.assertFalse(app.exception)
            self.assertEqual(app.metric[-1].value, "8")

    def test_live_dashboard(self):
        with TemporaryDirectory() as root:
            db = Path(root) / "web.sqlite3"
            site = Shop(db)
            try:
                with patch("shop.SHOP_DB", db), patch("shop.shop", site):
                    app = dashboard_test(self).run()
                    app.selectbox(key="area").set_value("Demonstration").run()
                    app.radio(key="workspace").set_value("Training shop").run()
                    app.button[0].click().run()
                    with urlopen(site.url, timeout=5) as res:
                        self.assertEqual(res.status, 200)
                    app.run()
                    self.assertFalse(app.exception)
                    self.assertEqual(app.metric[0].value, "1")
                    self.assertEqual(app.dataframe[0].value.status.tolist(), [200])
            finally:
                site.stop()
