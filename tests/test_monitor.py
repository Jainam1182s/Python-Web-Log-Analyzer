import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import agent
import backend
import monitor
from scenarios import identity_case
import storage


class WebsiteTests(unittest.TestCase):
    def test_address_policy(self):
        self.assertEqual(monitor.domain("https://Shop.Example/"), "shop.example")
        for bad in ("http://example.org", "https://127.0.0.1", "https://example.org:8443",
                    "https://user@example.org", "https://example.org/path", "https://example.org?x"):
            with self.assertRaises(ValueError):
                monitor.domain(bad)
        for ip in ("127.0.0.1","10.0.0.1","169.254.169.254","224.0.0.1"):
            with patch.object(socket,"getaddrinfo",return_value=[(None,None,None,None,(ip,443))]):
                with self.assertRaises(ValueError):
                    monitor.public_address("shop.example")

    def test_verification_expiry(self):
        with patch("monitor.request",return_value=(302,b"token",14,[])):
            with self.assertRaises(ValueError):
                monitor.connect("shop.example","token")
        site = monitor.Site("shop.example","proof","key")
        with patch("monitor.request",side_effect=[(200,b"proof\n",30,[]),(200,b"",30,["X"]),
                                                  (404,b"",30,[])]) as probe:
            site.check()
            self.assertEqual(site.samples[0]["state"],"Healthy")
            self.assertTrue(site.allowed("key"))
            site.check()
            self.assertFalse(site.allowed("key"))
            self.assertEqual(probe.call_count,3)

    def test_end_to_end(self):
        host = "shop.example"
        with tempfile.TemporaryDirectory() as tmp, patch.object(storage,"DATA",Path(tmp)), \
             patch.object(storage,"remote",return_value=False), TestClient(backend.api) as client:
            with patch("monitor.request",return_value=(200,b"proof",30,[])), \
                 patch.object(monitor.Site,"watch",return_value=None):
                key = monitor.connect(host,"proof")
            self.addCleanup(monitor.disconnect,host)
            path = Path(tmp)/"exercise.jsonl"
            state = Path(tmp)/"position.json"
            path.write_text(identity_case().to_json(orient="records",lines=True,date_format="iso"))
            url = "/v1/sites/"+host
            self.assertEqual(client.post(url+"/events").status_code,403)
            headers = {"Authorization":"Bearer "+key,"X-Delivery-ID":"a"*64}
            self.assertEqual(client.post(url+"/events",content=b"invalid",headers=headers).status_code,422)
            self.assertEqual(client.post(url+"/events",content=b"x"*524289,headers=headers).status_code,413)
            agent.forward(path,host,key,client,state,once=True,from_start=True)
            agent.forward(path,host,key,client,state,once=True)
            agent.forward(path,host,key,client,Path(tmp)/"replay.json",once=True,from_start=True)
            self.assertEqual(len(backend.recent(host)),7)
            self.assertTrue(backend.recent("other.example").empty)
            result = client.get(url+"/findings",headers=headers).json()
            self.assertEqual(len(result["findings"]),3)
            with path.open("a") as f:
                f.write(json.dumps(dict(source="access",timestamp="2026-01-01T12:15:00Z",
                                        ip="192.0.2.8",url="/cart?secret=123",status=200))+"\n")
            agent.forward(path,host,key,client,state,once=True)
            self.assertEqual(backend.recent(host).iloc[-1].url,"/cart")
            monitor.disconnect(host)
            self.assertEqual(client.get(url+"/status",headers=headers).status_code,403)

    def test_live_rotation_gap_and_partial_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"access.log"
            state = Path(tmp)/"cursor.json"
            line = json.dumps(dict(source="access",timestamp="2026-01-01T12:15:00Z",
                                   ip="192.0.2.8",url="/cart",status=200)).encode()
            path.write_bytes((line+b"\n")*3)
            agent.start_at_end(path,"shop.example",state)
            path.rename(path.with_suffix(".old"))

            def rotate(seconds):
                if path.exists():
                    raise StopIteration
                path.write_bytes(line)

            with patch("agent.time.sleep",side_effect=rotate), self.assertRaises(StopIteration):
                agent.forward(path,"shop.example",None,None,state)
            self.assertEqual(json.loads(state.read_text())["offset"],0)
            with path.open("ab") as stream:
                stream.write(b"\n")
            received = []
            for _ in range(2):
                agent.forward(path,"shop.example",None,None,state,
                              deliver=lambda _,batch: received.extend(batch))
            self.assertEqual([r["url"] for r in received],["/cart"])
