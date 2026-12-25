"""Shared rule metadata and session-only display aliases."""


EXTRA = [
    ("Failures across accounts", "auth", ["failure"], "ip", 5, "High",
     "Check for a shared gateway or SSO outage before investigating possible password spraying."),
    ("Missing path diversity", "access", [404], "ip", 12, "Medium",
     "Compare the distinct missing paths with crawler activity and recently removed content."),
    ("Rate limits", "access", [429], "ip", 4, "Medium",
     "Check client retry behavior and service quotas."),
    ("Request timeouts", "access", [408], "url", 5, "Low",
     "Compare network latency and request duration for this endpoint."),
    ("Oversized requests", "access", [413], "ip", 3, "Medium",
     "Check upload sizes and the configured request limit."),
    ("Unsupported methods", "access", [405], "ip", 4, "Medium",
     "Compare the methods with the published API and client version."),
    ("Gateway disruption", "access", [502, 504], "url", 4, "Medium",
     "Check upstream health and gateway timeouts."),
    ("Repeated bad requests", "access", [400], "ip", 8, "Low",
     "Review client compatibility and request validation errors."),
]
DISTINCT = {"Session IP changes": "ip", "Failures across accounts": "account",
            "Missing path diversity": "url"}
ATTACK = {"Account failures": "T1110.001", "Failures across accounts": "T1110.003",
          "Success after failures": "T1078"}
BASE = {"High": 70, "Medium": 40, "Low": 15}


def risk(priority, score, threshold, ips):
    return min(100, BASE[priority] + min(20, 5 * (score - threshold)) + (10 if ips > 1 else 0))


def mask(frame):
    result = frame.copy()
    for field, prefix in zip(("ip", "account", "session_id", "url"), ("IP", "Account", "Session", "/Path")):
        aliases = {}
        result[field] = [aliases.setdefault(v, f"{prefix}-{len(aliases)+1}") if v else ""
                         for v in frame[field]]
    for field in ("asset","resource","device","country","geo"):
        if field in result:
            aliases = {}
            result[field] = [aliases.setdefault(v, f"{field}-{len(aliases)+1}") if v else "" for v in result[field]]
    return result
