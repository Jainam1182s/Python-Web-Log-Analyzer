from io import BytesIO
import unittest

import pandas as pd
from streamlit.testing.v1 import AppTest

from analyzer import detect
from parser import parse_log_file


class TriageTests(unittest.TestCase):
    def test_invalid_and_empty(self):
        for raw in [b"", b"garbage", b'192.0.2.1 - - [invalid] "GET / HTTP/1.1" 200 -']:
            self.assertTrue(parse_log_file(BytesIO(raw)).empty)

    def test_combined(self):
        df = parse_log_file(BytesIO(
            b'bad\n::1 - - [10/Oct/2026:10:00:00 +0100] "GET /a?secret=x HTTP/2" 200 - "-" "agent"'
        ))
        self.assertEqual(df.attrs["skipped"], 1)
        self.assertEqual(df.timestamp[0].hour, 9)
        self.assertEqual(df.url[0], "/a")
        self.assertEqual(df["size"][0], 0)

    def test_inclusive_window(self):
        df = parse_log_file("samples/sample.log")
        hits = df[df.status == 401].copy()
        hits.loc[hits.index[-1], "timestamp"] = hits.timestamp.min() + pd.Timedelta(minutes=5)
        self.assertEqual(len(detect(hits.iloc[::-1])), 1)
        hits.loc[hits.index[-1], "timestamp"] += pd.Timedelta(seconds=1)
        self.assertTrue(detect(hits).empty)

    def test_dashboard(self):
        app = AppTest.from_file("../app.py").run(timeout=30)
        app.selectbox(key="area").set_value("Demonstration").run()
        app.radio(key="workspace").set_value("SOC Simulation").run()
        self.assertFalse(app.exception)
        app.selectbox(key="exercise_choice").set_value("Access sample").run()
        self.assertEqual(list(app.dataframe[0].value.events), [5, 8])
        app.selectbox(key="ip_choice").select("192.0.2.42").run()
        self.assertFalse(app.exception)
        self.assertEqual(list(app.dataframe[2].value.status), [401] * 5 + [200])
