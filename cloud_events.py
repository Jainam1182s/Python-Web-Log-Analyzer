"""Project selected audit records onto the analyzer schema without copying raw payloads."""
from hashlib import sha256
from ipaddress import ip_address
import json
from pathlib import Path


def alias(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Expected identifier")
    return sha256(value.encode()).hexdigest()[:24]


def project(event):
    if "eventSource" in event and "eventName" in event:
        provider = "aws"
        stamp, ip = event["eventTime"], event["sourceIPAddress"]
        identity = event["userIdentity"]
        actor = identity.get("arn") or identity.get("principalId") or identity.get("userName")
        identifier = event.get("eventID")
        name = event["eventName"]
        target = event.get("requestParameters") or {}
        resource = target.get("roleName") or target.get("userName") or target.get("key")
        if name == "ConsoleLogin" and event["eventSource"] == "signin.amazonaws.com":
            result = event["responseElements"]["ConsoleLogin"]
            source, action = "auth", {"Success":"success", "Failure":"failure"}[result]
            if action == "success" and event.get("errorCode"):
                raise ValueError("Conflicting result")
        elif event.get("errorCode"):
            source, action = "api", "denied" if event["errorCode"] in (
                "AccessDenied", "AccessDeniedException", "UnauthorizedOperation") else "request"
        elif event["eventSource"] == "iam.amazonaws.com" and name in (
                "AttachRolePolicy", "AttachUserPolicy", "PutRolePolicy", "PutUserPolicy", "AddUserToGroup"):
            source, action = "cloud", "role_change"
        else:
            source, action = "api", "request"
    elif "protoPayload" in event:
        provider = "gcp"
        record = event["protoPayload"]
        if record["@type"] != "type.googleapis.com/google.cloud.audit.AuditLog":
            raise ValueError("Unsupported payload")
        stamp, ip = event["timestamp"], record["requestMetadata"]["callerIp"]
        actor = record["authenticationInfo"]["principalEmail"]
        identifier = event.get("insertId")
        resource = record.get("resourceName")
        code = record.get("status", {}).get("code", 0)
        if type(code) is not int:
            raise ValueError("Invalid status")
        method = record["methodName"].split(".")[-1]
        if code == 0 and method in ("SetIamPolicy", "setIamPolicy"):
            source, action = "cloud", "role_change"
        else:
            source, action = "api", "denied" if code == 7 else "request"
    elif "operationName" in event:
        provider = "azure"
        stamp, ip = event["eventTimestamp"], event["httpRequest"]["clientIpAddress"]
        actor, identifier = event["caller"], event.get("eventDataId")
        resource = event.get("resourceId")
        status = event["status"]["value"].lower()
        operation = event["operationName"]["value"].lower()
        if status == "succeeded" and operation in (
                "microsoft.authorization/roleassignments/write",
                "microsoft.authorization/roleassignments/delete"):
            source, action = "cloud", "role_change"
        else:
            denied = status == "failed" and event.get("subStatus", {}).get("value", "").lower() in (
                "forbidden", "unauthorized", "403", "401")
            source, action = "api", "denied" if denied else "request"
    else:
        raise ValueError("Unknown audit schema")

    if not isinstance(ip, str) or "%" in ip:
        raise ValueError("Expected client IP")
    return dict(timestamp=stamp, ip=str(ip_address(ip)), account=provider+"-"+alias(actor),
                asset=provider, source=source, action=action,
                resource=alias(resource) if resource else "",
                event_id=provider+"-"+alias(identifier) if identifier else "")


def convert(source, destination):
    """Unwrap small exports. JSON Lines should go directly into the normal reader."""
    from events import normalize
    with source.open("rb") as stream:
        raw = stream.read(16*1024*1024 + 1)
    if len(raw) > 16*1024*1024:
        raise ValueError("Use a JSON Lines export above 16 MiB")
    data = json.loads(raw)
    if isinstance(data, dict):
        data = next((data[k] for k in ("Records","entries","value") if k in data), [data])
    if not isinstance(data, list):
        raise ValueError("Expected an array of audit records")
    accepted = 0
    with destination.open("x", encoding="utf8") as out:
        for event in data:
            try:
                line = json.dumps(project(event))
                normalize(line, track_id=True)
            except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                continue
            out.write(line+"\n")
            accepted += 1
    return accepted, len(data)-accepted


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    ok, skipped = convert(args.input, args.output)
    print(f"{ok} converted, {skipped} skipped")
    if not ok:
        raise SystemExit(1)
