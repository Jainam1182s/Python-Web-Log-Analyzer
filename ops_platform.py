"""Optional Linux journal and macOS diagnostic metadata adapters. Local storage only."""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import time

import ops_endpoint as local

LINUX="Linux journal"
MAC="User diagnostic reports"


def linux(cursor):
    args=["/usr/bin/journalctl","--no-pager","--quiet","--output=json",
          "--output-fields=PRIORITY","--priority=err","--lines=200"]
    if cursor is not None:
        args.append("--since=@"+str(cursor//1000000))
    result=subprocess.run(args,capture_output=True,text=True,check=True,timeout=15)
    rows=[]
    latest=cursor or int(time.time()*1000000)
    for line in result.stdout.splitlines():
        item=json.loads(line)
        seq=int(item["__REALTIME_TIMESTAMP"])
        latest=max(latest,seq)
        if cursor is not None and seq>cursor:
            rows.append((seq,seq//1000000,int(item["PRIORITY"])))
    return {"status":"Gap" if len(rows)==200 else "Ready","cursor":latest,"events":rows}


def mac(cursor):
    root=Path.home()/"Library"/"Logs"/"DiagnosticReports"
    latest=cursor or time.time_ns()
    rows=[]
    for report in root.iterdir():
        if report.is_symlink() or report.suffix not in (".crash",".ips",".hang"):
            continue
        at=report.stat().st_mtime_ns
        latest=max(latest,at)
        if cursor is not None and at>cursor:
            seq=int(sha256(str(report).encode()).hexdigest()[:15],16)
            rows.append((seq,at//1000000000,1))
    return {"status":"Ready","cursor":latest,"events":rows}


def run(once=False):
    if sys.platform=="darwin":
        name,read,labels=MAC,mac,{1:"New diagnostic report"}
    elif sys.platform=="linux":
        name,read,labels=LINUX,linux,{0:"Emergency",1:"Alert",2:"Critical",3:"Error"}
    else:
        raise SystemExit("Use the Windows monitor on this platform.")
    def collect(request):
        return {name:read(request[0]["cursor"])}
    with closing(local.connect(local.ROOT)) as db:
        while True:
            try:
                local.poll(db,collect,{name:labels})
            except (OSError,ValueError,KeyError,subprocess.SubprocessError):
                local.poll(db,lambda _: {},{name:labels})
            if once:
                return
            time.sleep(30)


if __name__=="__main__":
    run("--once" in sys.argv)
