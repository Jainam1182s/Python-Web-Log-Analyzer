import unittest
from unittest.mock import patch
from streamlit.testing.v1 import AppTest

from pathlib import Path
from historical import datasets, synthetic


class ReplayTests(unittest.TestCase):
    def test_public_replay(self):
        self.assertEqual(len(synthetic()["rows"]), 60)
        app = AppTest.from_file("app.py", default_timeout=30).run()
        app.radio(key="workspace").set_value("Historical replay").run()
        self.assertFalse(app.exception)
        self.assertEqual(app.selectbox[0].value, "synthetic")
        self.assertEqual(app.metric[0].value, f'{sum(map(sum, synthetic()["rows"])):,}')

    @unittest.skipUnless(Path("traffic.json").exists(), "Optional local archives")
    def test_local_schema(self):
        sources = datasets()
        self.assertEqual(len(sources), 4)
        for key, data in sources.items():
            rows = data["rows"]
            self.assertGreater(sum(map(sum, rows)), 0)
            self.assertTrue(all(len(r) == 5 for r in rows))

    @unittest.skipUnless(Path("traffic.json").exists(), "Optional local archives")
    def test_private_fields_rejected(self):
        invalid = {k: [v["start"], v["rows"]] for k, v in datasets().items()}
        invalid["shop"][1][0][0] = "unexpected text"
        with patch("historical.json.loads", return_value=invalid):
            with self.assertRaises(ValueError):
                datasets()

    @unittest.skipUnless(Path("traffic.json").exists(), "Optional local archives")
    def test_local_replay(self):
        app = AppTest.from_file("app.py", default_timeout=30).run()
        app.radio(key="workspace").set_value("Historical replay").run()
        self.assertFalse(app.exception)
        for key, data in datasets().items():
            app.selectbox[0].set_value(key).run()
            self.assertFalse(app.exception)
            self.assertEqual(app.metric[0].value, f'{sum(map(sum, data["rows"])):,}')
        full_total = int(app.metric[0].value.replace(",", ""))
        app.button[0].click().run()
        self.assertFalse(app.exception)
        self.assertLess(int(app.metric[0].value.replace(",", "")), full_total)
