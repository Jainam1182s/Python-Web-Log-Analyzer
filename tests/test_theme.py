import unittest
from streamlit.testing.v1 import AppTest


class ThemeTests(unittest.TestCase):
    def test_theme_preserves_analysis(self):
        app = AppTest.from_file("../app.py", default_timeout=30).run()
        app.selectbox(key="area").set_value("Demonstration").run()
        app.radio(key="workspace").set_value("SOC Simulation").run()
        self.assertEqual(app.radio(key="theme").value, "System")
        for choice in ("Dark", "Light", "System"):
            app.radio(key="theme").set_value(choice).run()
            self.assertFalse(app.exception)
            self.assertEqual(app.radio(key="theme").value, choice)
            self.assertEqual([m.value for m in app.metric], ["4", "13", "3", "8"])
