import unittest
from tests import dashboard_test


class ThemeTests(unittest.TestCase):
    def test_theme_preserves_analysis(self):
        app = dashboard_test(self).run()
        app.selectbox(key="area").set_value("Demonstration").run()
        app.radio(key="workspace").set_value("SOC Simulation").run()
        self.assertEqual(app.radio(key="theme").value, "System")
        for choice in ("Dark", "Light", "System"):
            app.radio(key="theme").set_value(choice).run()
            self.assertFalse(app.exception)
            self.assertEqual(app.radio(key="theme").value, choice)
            self.assertEqual([m.value for m in app.metric], ["4", "13", "3", "8"])
