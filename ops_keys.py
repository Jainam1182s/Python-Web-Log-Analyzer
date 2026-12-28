"""Generate fresh credentials for ONE tenant. Run in a private terminal."""
import hashlib
import json
import secrets

if __name__=="__main__":
    users = {}
    for role in ("admin","analyst","viewer","agent"):
        token = secrets.token_urlsafe(36)
        print(role, token)
        users[hashlib.sha256(token.encode()).hexdigest()] = [role,role+"-1"]
    print("WLA_USERS="+json.dumps(users,separators=(",",":")))
    print("WLA_EVIDENCE_KEY="+secrets.token_hex(32))
