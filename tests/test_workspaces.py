import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests import dashboard_test
import storage


class Workspaces(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(storage, "DATA", Path(tmp.name)))
        self.enterContext(patch.object(storage, "remote", return_value=False))
        self.app = dashboard_test(self).run()

    def page(self, name):
        self.app.radio(key="workspace").set_value(name).run()
        self.assertFalse(self.app.exception)

    def test_setup_and_settings(self):
        a=self.app
        a.radio(key="first-source").set_value("A growing log on this computer").run()
        next(b for b in a.button if b.label=="Continue setup").click().run()
        self.assertEqual(a.radio(key="workspace").value,"Data sources")
        self.assertTrue(any(x.value=="Private agent" for x in a.selectbox))
        self.page("Settings")
        next(b for b in a.button if b.label=="Detection rules").click().run()
        self.assertEqual(a.radio(key="workspace").value,"Detection rules")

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

    def test_queue_filters_keep_evidence_link(self):
        a = self.app
        a.selectbox(key="area").set_value("Demonstration").run()
        self.page("SOC Simulation")
        self.page("Alerts")
        self.assertEqual(len(a.dataframe[0].value.columns), 6)
        a.text_input[0].set_value("no match here").run()
        self.assertFalse(a.dataframe)
        self.assertFalse(any(b.label == "Investigate" for b in a.button))
        a.text_input[0].set_value("  missing paths ").run()
        self.assertEqual(set(a.dataframe[0].value.rule), {"Missing paths"})
        next(c for c in a.checkbox if c.label == "Show all finding details").check().run()
        self.assertIn("next_check", a.dataframe[0].value)
        choice = next(s for s in a.selectbox if s.label == "Open evidence").value
        self.assertEqual(choice, a.dataframe[0].value.index[0])
        next(b for b in a.button if b.label == "Investigate").click().run()
        self.assertFalse(a.exception)
        self.assertEqual(a.title[0].value, "Investigations")

    def test_separate_settings(self):
        self.page("Detection rules")
        self.app.slider[0].set_value(12).run()
        self.app.checkbox(key="Operationaldedup").uncheck().run()
        self.app.number_input(key="OperationalAccount failures").set_value(6).run()
        self.assertFalse(self.app.warning)
        self.page("Overview")
        self.page("Detection rules")
        self.assertEqual(self.app.slider[0].value,12)
        self.assertFalse(self.app.checkbox(key="Operationaldedup").value)
        self.assertEqual(self.app.number_input(key="OperationalAccount failures").value,6)
        next(b for b in self.app.button if b.label=="Restore default thresholds").click().run()
        self.assertEqual(self.app.slider[0].value,5)
        self.assertTrue(self.app.checkbox(key="Operationaldedup").value)
        self.assertEqual(self.app.number_input(key="OperationalAccount failures").value,3)
        self.app.slider[0].set_value(12).run()
        self.app.selectbox(key="area").set_value("Demonstration").run()
        self.page("SOC Simulation")
        self.assertEqual(self.app.slider[0].value,5)
        storage.review_history("same",{"notes":"example"},training=True)
        self.assertEqual(storage.review_history("same"),[])
        self.assertEqual(storage.review_history("same",training=True),[{"notes":"example"}])
