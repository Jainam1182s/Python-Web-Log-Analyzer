"""Opt-in status only. This helper is never launched by the Windows tray monitor."""
import argparse
import getpass
from pathlib import Path
import re
import sys
import time

import httpx

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import ops_endpoint


def status(info):
    if not info or info[0]!="Running":
        return "paused" if info and info[0]=="Paused" else "unavailable"
    flags=[s["status"] in ("Ready","Initialized") for s in info[1]]
    return "ready" if flags and all(flags) else "partial" if any(flags) else "unavailable"


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("origin")
    cli.add_argument("--once",action="store_true")
    args=cli.parse_args()
    if not re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[0-9]+)?",args.origin):
        cli.error("Expected an HTTPS origin without a path")
    key=getpass.getpass("Managed device key: ")
    if not key.startswith("device."):
        cli.error("Expected a managed device credential")
    with httpx.Client(timeout=8,trust_env=False,follow_redirects=False) as client:
        while True:
            state=status(ops_endpoint.summary())
            client.post(args.origin+"/device/health",headers={"Authorization":"Bearer "+key},
                        json={"status":state}).raise_for_status()
            if args.once:
                break
            time.sleep(60)
