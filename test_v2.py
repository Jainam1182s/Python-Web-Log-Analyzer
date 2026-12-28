import json
from pathlib import Path
import tempfile
import unittest
import pandas as pd

from analyzer import detect
from cloud_events import convert
from events import normalize, parse_log_line, frame
from signals import volume_signal, new_alerts

STAMP = "2026-01-01T00:00:00Z"
IP = "192.0.2.15"


def login(outcome):
    return dict(eventTime=STAMP, eventSource="signin.amazonaws.com", eventName="ConsoleLogin",
                sourceIPAddress=IP, userIdentity=dict(arn="test-identity"),
                responseElements=dict(ConsoleLogin=outcome), extra="private-input")


class UpgradeTests(unittest.TestCase):
    def test_cloudtrail(self):
        rows = []
        for i, result in enumerate(["Failure"] * 3 + ["Success"]):
            event = dict(login(result), eventTime=f"2026-01-01T00:00:0{i}Z")
            row = normalize(json.dumps(event))
            self.assertNotIn("private-input", str(row))
            self.assertNotIn("test-identity", str(row))
            rows.append(row)
        self.assertIn("Success after failures", detect(frame(rows)).rule.values)
        self.assertIsNone(parse_log_line(json.dumps(login("Unknown"))))
        with tempfile.TemporaryDirectory() as tmp:
            src, dest = Path(tmp)/"input.json", Path(tmp)/"output.jsonl"
            src.write_text(json.dumps({"Records":[login("Success"), {}]}), encoding="utf8")
            self.assertEqual(convert(src, dest), (1, 1))
            self.assertEqual(normalize(dest.read_text())["action"], "success")
            with self.assertRaises(FileExistsError):
                convert(src, dest)

    def test_permissions(self):
        payload = {"@type":"type.googleapis.com/google.cloud.audit.AuditLog",
                   "requestMetadata":{"callerIp":IP}, "methodName":"SetIamPolicy",
                   "authenticationInfo":{"principalEmail":"example@example.invalid"}}
        google = dict(timestamp=STAMP, protoPayload=payload)
        azure = dict(eventTimestamp=STAMP, httpRequest=dict(clientIpAddress=IP),
                     caller="example@example.invalid", status=dict(value="Succeeded"),
                     operationName=dict(value="Microsoft.Authorization/roleAssignments/write"))
        for event in (google, azure):
            self.assertEqual(normalize(json.dumps(event))["action"], "role_change")
        payload["status"] = dict(code=7)
        azure.update(status=dict(value="Failed"), subStatus=dict(value="Forbidden"))
        for event in (google, azure):
            self.assertEqual(normalize(json.dumps(event))["action"], "denied")
        payload["requestMetadata"]["callerIp"] = "redacted"
        self.assertIsNone(parse_log_line(json.dumps(google)))

    def test_baseline(self):
        self.assertIsNone(volume_signal(pd.Series([1]*5)))
        self.assertFalse(volume_signal(pd.Series([10]*5+[30]))["unusual"])
        result = volume_signal(pd.Series([10]*5+[31]))
        self.assertTrue(result["unusual"])
        self.assertEqual(result["baseline"], 10)

    def test_session_alerts(self):
        snapshot = dict(ids={0:"a",1:"b"}, alerts=pd.DataFrame(dict(priority=["High","Medium"])))
        state = {}
        self.assertEqual(new_alerts(state, snapshot), 0)
        state["notify"] = "High only"
        self.assertEqual(new_alerts(state, snapshot), 1)
        self.assertEqual(new_alerts(state, snapshot), 0)
        state["notify"] = "High and medium"
        self.assertEqual(new_alerts(state, snapshot), 1)
