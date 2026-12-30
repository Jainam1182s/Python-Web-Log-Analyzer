"""Create synthetic events entirely in memory, without network requests."""
import json
from datetime import datetime, timedelta, timezone
from secrets import token_hex

from events import frame, normalize

CASES = ["Normal browsing", "Sign-in review", "Application errors", "Firewall denials", "Missing pages", "Cross-account review", "Repeated records", "Failed sign-ins to export"]


def generate(case, *, now=None, ref=None):
    now = now or datetime.now(timezone.utc)
    ref = ref or token_hex(3)
    events = []

    def add(source, action, host=10, **fields):
        events.append(dict(source=source, action=action, ip=f"192.0.2.{host}",
                           session_id="lab-" + ref, account="demo-" + ref, **fields))

    if case == "Normal browsing":
        for path in ["/", "/journal.html", "/pen.html", "/cart.html"]:
            add("access", "request", status=200, url=path)
    elif case in ("Sign-in review", "Failed sign-ins to export"):
        for host in (10, 10, 11):
            add("auth", "failure", host)
        add("auth", "success", 11)
        if case == "Failed sign-ins to export":
            add("cloud", "export", 11, records=800, asset="billing")
    elif case == "Application errors":
        for _ in range(3):
            add("access", "request", url="/checkout", status=503)
            add("app", "error")
    elif case == "Firewall denials":
        for _ in range(4):
            add("firewall", "deny")
    elif case == "Cross-account review":
        for index in range(5):
            add("auth", "failure")
            events[-1]["account"] += f"-{index}"
    elif case == "Repeated records":
        for _ in range(8):
            add("access", "request", url="/old-link", status=404)
        add("auth", "failure")
    elif case == "Missing pages":
        for i in range(8):
            add("access", "request", url=f"/retired/{i}", status=404)
    else:
        raise ValueError("Unknown exercise")
    for i, event in enumerate(events):
        event["timestamp"] = (now - timedelta(seconds=(len(events)-1-i)*20)).isoformat()
    if case == "Repeated records":
        events.extend([events[-1].copy(), events[-1].copy()])
    return frame([normalize(json.dumps(event)) for event in events])


def identity_case():
    """One synthetic identity and its subsequent cloud audit events."""
    rows = []
    for i,(source,action) in enumerate([("identity","mfa")]*4 + [("identity","success"),
                                     ("cloud","role_change"),("cloud","export")]):
        rows.append(normalize(json.dumps(dict(source=source,action=action,account="training-01",
            ip="192.0.2.44",device="tablet-7",asset="billing",criticality="critical",
            session_id="training-session",timestamp=f"2026-01-01T12:00:{i:02d}Z",
            records=12000 if action=="export" else 0))))
    return frame(rows)
