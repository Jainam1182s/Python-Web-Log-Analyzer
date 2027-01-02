import json
import unittest

from events import normalize
from ops_rules import DEFAULT, evaluate, validate, correlation_row


def event(i, status=405, origin="agent/shop", **extra):
    row=normalize(json.dumps(dict(source="access",timestamp=f"2026-03-01T00:{i//60:02}:{i%60:02}Z",
                                  ip="192.0.2.9",url="/Shop/cart",status=status,**extra)))
    return correlation_row(row,origin,i)


class WebPolicy(unittest.TestCase):
    def test_window_and_scope(self):
        rule="Repeated HTTP protocol errors"
        def count(rows,**kwargs):
            return sum(f["rule"]==rule for f in evaluate(rows,dict(DEFAULT,**kwargs)))
        base=[event(i) for i in range(4)]
        self.assertEqual(count(base+[event(60)]),1)
        self.assertEqual(count(base+[event(61),event(1),event(2)]),0)
        self.assertEqual(count(base+[event(6,origin="agent/b"),event(7,asset="other"),event(8,200)]),0)
        self.assertEqual(count(base,thresholds={rule:4}),1)
        self.assertEqual(count(base+[event(6)],disabled=[rule]),0)

    def test_selection_filter_and_invalid_operators(self):
        raw="""title: Shop
logsource: {product: wla}
detection:
  selection:
    url|startswith: [/shop/, /admin/]
    status: [405, 400]
  filter:
    asset: training
  condition: selection and not filter
"""
        rows=[event(1),event(2,asset="training"),event(3,200)]
        hits=[r for r in evaluate(rows,dict(DEFAULT,sigma=raw)) if r["rule"]=="Sigma / Shop"]
        self.assertEqual(len(hits),1)
        for bad in ("re","contains|all",""):
            with self.assertRaises(ValueError):
                validate(dict(DEFAULT,sigma=raw.replace("startswith",bad)))
        with self.assertRaises(ValueError):
            validate(dict(DEFAULT,indicators=["sha256:bad"]))

    def test_method_sequence(self):
        def hits(rows):
            return [r for r in evaluate(rows,DEFAULT) if r["rule"]=="HTTP method change after rejection"]
        first=[event(1),event(2,method="PATCH")]
        self.assertEqual(hits([event(3,201,method="POST")]+first)[0]["evidence_ids"],[1,2,3])
        for last in (event(2,201,method="POST"),event(62,201,method="POST"),
                     event(3,201,method="POST",session_id="other"),event(3,200)):
            self.assertEqual(hits(first+[last]),[])
