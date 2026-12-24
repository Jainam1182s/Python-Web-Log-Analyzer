"""Small labeled rule checks, not estimates of production performance."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import shutil
import subprocess
import unittest

from analyzer import RULES, detect, prepare_events
from events import frame, normalize


def examples():
    # Labels are independent of runtime rule definitions. One target rule per example.
    specs = [
        ("Repeated denials", 401, 5), ("Missing paths", 404, 8),
        ("Server errors", 503, 3), ("Account failures", "auth", 3),
        ("Success after failures", "auth", 3), ("Firewall denials", "firewall", 4),
        ("Application errors", "app", 3), ("Session IP changes", "session", 2),
        ("Failures across accounts", "auth", 5), ("Missing path diversity", 404, 12),
        ("Rate limits", 429, 4), ("Request timeouts", 408, 5),
        ("Oversized requests", 413, 3), ("Unsupported methods", 405, 4),
        ("Gateway disruption", 502, 4), ("Repeated bad requests", 400, 8),
    ]
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for rule, kind, count in specs:
        rows = []
        for i in range(count):
            event = dict(timestamp=(start+timedelta(seconds=i)).isoformat(), ip="192.0.2.1",
                         session_id="training", account="user")
            if isinstance(kind, int):
                event.update(source="access", status=kind, url=f"/p{i}" if kind==404 else "/p")
            elif kind == "session":
                event.update(source="app", action="ok", ip=f"192.0.2.{i+1}")
            else:
                event.update(source=kind, action={"app":"error","auth":"failure","firewall":"deny"}[kind])
                if rule == "Failures across accounts":
                    event["account"]=f"user{i}"
            rows.append(normalize(json.dumps(event)))
        tail = []
        if rule == "Success after failures":
            tail = [dict(rows[-1], action="success", timestamp=(start+timedelta(seconds=5)).isoformat())]
        yield rule, True, rows+tail, "threshold"
        yield rule, False, rows[:-1]+tail, "below threshold"
        if rule in ("Account failures","Server errors","Firewall denials"):
            yield rule, False, [rows[0]]*count, "duplicated import"
        if rule == "Missing paths":
            yield rule, False, [dict(r,url="/broken") for r in rows], "broken link"
            yield rule, True, [dict(r,url="/target") for r in rows], "single targeted path"
        if rule == "Repeated denials":
            yield rule, False, rows, "authorized client with expired credentials"
            yield rule, True, [rows[0]]*count, "distinct attempts with coarse timestamps"


def evaluate(filtered):
    counts = dict(TP=0, FP=0, TN=0, FN=0)
    results = []
    for rule, label, rows, note in examples():
        batch, _ = prepare_events(frame(rows), filtered)
        hit = rule in set(detect(batch, varied_paths=filtered).rule)
        counts[("T" if label == hit else "F") + ("P" if hit else "N")] += 1
        results.append((rule, label, hit, note))
    tp, fp, tn, fn = (counts[k] for k in ("TP","FP","TN","FN"))
    counts.update(precision=tp/(tp+fp), recall=tp/(tp+fn), F1=2*tp/(2*tp+fp+fn),
                  accuracy=(tp+tn)/len(results))
    return counts, results


class AccuracyTests(unittest.TestCase):
    def test_tradeoffs(self):
        before, _ = evaluate(False)
        after, results = evaluate(True)
        self.assertEqual({r[0] for r in results}, {r[0] for r in RULES})
        self.assertEqual((before["FP"],after["FP"],after["FN"]), (5,1,2))
        for rule, expected, found, note in results:
            if note in ("threshold","below threshold"):
                self.assertEqual(found, expected, rule)

    def test_later_diverse_window(self):
        rows = next(rows for name,_,rows,note in examples() if note=="broken link")
        events = rows + [dict(rows[-1],url="/second",timestamp="2026-01-01T00:05:01Z")]
        self.assertIn("Missing paths",set(detect(frame(events),varied_paths=True).rule))

    @unittest.skipUnless(shutil.which("node"),"Node required")
    def test_browser_agrees(self):
        script = Path("demo.js").read_text("utf8") + """
const {cases,rules}=JSON.parse(require('fs').readFileSync(0,'utf8'));
console.log(JSON.stringify([false,true].map(on=>cases.map(([name,_,rows])=>
  analyze(prepareEvents(rows,on).events,rules,5,{},on).some(a=>a.rule===name)))));
"""
        raw = subprocess.check_output(["node","-e",script],text=True,
            input=json.dumps(dict(cases=list(examples()), rules=RULES)))
        self.assertEqual(json.loads(raw), [[r[2] for r in evaluate(on)[1]] for on in (False,True)])


if __name__ == "__main__":
    for filtered in (False,True):
        metrics, results = evaluate(filtered)
        print("Filters", "on" if filtered else "off", len(results), "cases",metrics)
        for rule, expected, found, reason in results:
            if expected != found:
                print("  ", "Missed" if expected else "False positive", rule, reason)
