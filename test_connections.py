import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import backend
import connections
import monitor
from scenarios import identity_case
import storage


class ConnectionTests(unittest.TestCase):
    host = "shop.example"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(patch.object(storage, "DATA", self.root))
        self.enterContext(patch.object(storage, "remote", return_value=False))
        self.enterContext(patch.object(connections, "loaded", False))
        self.enterContext(patch("monitor.request", return_value=(200, b"proof", 30, [])))
        self.enterContext(patch("monitor.Site.watch"))
        self.enterContext(patch("connections.watch"))
        self.addCleanup(monitor.disconnect, self.host)

    def test_resume_and_revoke(self):
        path = self.root / "demo.jsonl"
        path.write_text("existing line\n")
        connections.connect(self.host, "proof", path)
        site = monitor.SITES[self.host]
        connections.tick(site)
        self.assertEqual(site.skipped, 0)
        self.assertEqual(site.review, (0, 0))
        monitor.disconnect(self.host)  # Simulate a stopped process.
        with path.open("a") as stream:
            stream.write(identity_case().to_json(orient="records", lines=True, date_format="iso"))
        connections.restore()
        site = monitor.SITES[self.host]
        connections.tick(site)
        self.assertTrue(backend.recent(self.host).empty)
        site.check()
        connections.tick(site)
        connections.tick(site)
        self.assertEqual(site.review, (7, 3))
        self.assertEqual(len(backend.recent(self.host)), 7)
        connections.disconnect(self.host)
        self.assertFalse(connections.registry(self.host).exists())
        self.assertFalse(connections.active(site))

    @patch("backend.start")
    def test_agent_restart_requires_proof(self, start):
        key = connections.connect(self.host, "proof")
        self.assertNotIn(key, connections.registry(self.host).read_text())
        monitor.disconnect(self.host)
        connections.restore()
        site = monitor.SITES[self.host]
        self.assertFalse(site.allowed(key))
        with TestClient(backend.api) as client:
            status = "/v1/sites/shop.example/status"
            self.assertEqual(client.get(status, headers={"Authorization":"Bearer "+key}).status_code, 503)
            self.assertEqual(client.get(status).status_code, 403)
        site.check()
        self.assertTrue(site.allowed(key))
        with patch("monitor.verified", return_value=False):
            site.check()
        self.assertFalse(site.allowed(key))
        self.assertEqual(start.call_count, 2)

    def test_failed_proof(self):
        with self.assertRaises(ValueError):
            connections.connect(self.host, "wrong")
        self.assertFalse(connections.registry(self.host).exists())
