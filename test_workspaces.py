import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest
import storage


class Workspaces(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(storage, "DATA", Path(tmp.name)))
        self.enterContext(patch.object(storage, "remote", return_value=False))
        self.enterContext(patch("connections.restore"))
        self.app = AppTest.from_file("app.py", default_timeout=30).run()

    def page(self, name):
        self.app.radio(key="workspace").set_value(name).run()
        self.assertFalse(self.app.exception)

    def test_separate_centers(self):
        a = self.app
        self.assertEqual(a.selectbox(key="area").value, "Operational")
        self.assertEqual(a.title[0].value, "Security overview")
        self.assertFalse(a.metric)
        self.page("Data sources")
        self.assertNotIn("Local shop",a.selectbox[0].options)
        a.selectbox(key="area").set_value("Demonstration").run()
        self.assertNotIn("Log Analysis",a.radio(key="workspace").options)
        self.page("SOC Simulation")
        self.page("Overview")
        self.assertEqual(a.metric[1].value, "8")
        self.page("Alerts")
        next(b for b in a.button if b.label=="Investigate").click().run()
        self.assertFalse(a.exception)
        self.assertEqual(a.title[0].value,"Investigations")
        self.assertTrue(a.text_area)
        self.page("Reports")
        self.assertEqual(len(a.get("download_button")),3)
        a.selectbox(key="area").set_value("Operational").run()
        self.assertFalse(a.metric)
        self.page("Reports")
        self.assertFalse(a.get("download_button"))
        self.page("Alerts")
        self.assertFalse(a.dataframe)

    def test_separate_settings(self):
        self.page("Detection rules")
        self.app.slider[0].set_value(12).run()
        self.page("Overview")
        self.page("Detection rules")
        self.assertEqual(self.app.slider[0].value,12)
        next(b for b in self.app.button if b.label=="Restore default thresholds").click().run()
        self.assertEqual(self.app.slider[0].value,5)
        self.app.slider[0].set_value(12).run()
        self.app.selectbox(key="area").set_value("Demonstration").run()
        self.page("SOC Simulation")
        self.assertEqual(self.app.slider[0].value,5)
        storage.review_history("same",{"notes":"example"},training=True)
        self.assertEqual(storage.review_history("same"),[])
        self.assertEqual(storage.review_history("same",training=True),[{"notes":"example"}])
