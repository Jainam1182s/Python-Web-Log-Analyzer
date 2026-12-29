"""Read one overlapping audit interval. Schedule separately from detection."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import argparse
import json
import os
import re
import time

from events import normalize
from ops_store import audit, database, get, ingest, put


def pages(provider, start, end):
    if provider=="aws":
        import boto3
        pager = boto3.client("cloudtrail").get_paginator("lookup_events")
        for page in pager.paginate(StartTime=start,EndTime=end):
            yield [json.loads(r["CloudTrailEvent"]) for r in page["Events"]]
            time.sleep(.55)
        return
    import httpx
    token = None
    start,end = [d.strftime("%Y-%m-%dT%H:%M:%SZ") for d in (start,end)]
    if provider=="gcp":
        import google.auth
        from google.auth.transport.requests import Request
        credentials,project = google.auth.default(scopes=["https://www.googleapis.com/auth/logging.read"])
        credentials.refresh(Request())
        token = credentials.token
        body = dict(resourceNames=["projects/"+project],pageSize=200,
                    filter=f'protoPayload."@type"="type.googleapis.com/google.cloud.audit.AuditLog" AND timestamp >= "{start}" AND timestamp <= "{end}"')
        url = "https://logging.googleapis.com/v2/entries:list"
        while True:
            page = httpx.post(url,json=body,headers={"Authorization":"Bearer "+token},timeout=30).raise_for_status().json()
            yield page.get("entries",[])
            if not page.get("nextPageToken"):
                return
            body["pageToken"]=page["nextPageToken"]
    else:
        from azure.identity import DefaultAzureCredential
        from uuid import UUID
        sub = UUID(os.environ["AZURE_SUBSCRIPTION_ID"])
        token = DefaultAzureCredential().get_token("https://management.azure.com/.default").token
        prefix = "https://management.azure.com/subscriptions/"+str(sub)+"/"
        url = prefix+"providers/microsoft.insights/eventtypes/management/values"
        params = {"api-version":"2015-04-01","$filter":f"eventTimestamp ge '{start}' and eventTimestamp le '{end}'"}
        while url:
            if not url.lower().startswith(prefix):
                raise ValueError("Unexpected activity log continuation")
            page = httpx.get(url,params=params,headers={"Authorization":"Bearer "+token},timeout=30).raise_for_status().json()
            yield page["value"]
            url,params = page.get("nextLink"),None


def sync(db,provider,alias,now):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,48}",alias):
        raise ValueError("Invalid source alias")
    origin = provider+"/"+alias
    since = get(db,origin,int(now.timestamp())-900)
    start = datetime.fromtimestamp(since,tz=timezone.utc)-timedelta(minutes=5)
    end = min(now,start+timedelta(hours=1))
    accepted = skipped = 0
    for page in pages(provider,start,end):
        rows = []
        for item in page:
            try:
                row = normalize(json.dumps(item),track_id=True)
                key = row.pop("event_id") or sha256(json.dumps(row,sort_keys=True).encode()).hexdigest()
                rows.append((key,row))
            except (ValueError,KeyError,TypeError,AttributeError,OverflowError,RecursionError):
                skipped+=1
        accepted+=ingest(db,origin,rows)
        db.commit()
    if skipped:
        db.execute("BEGIN IMMEDIATE")
        put(db,"cloud_skips",get(db,"cloud_skips",0)+skipped)
    put(db,origin,int(end.timestamp()))
    audit(db,"cloud",f"{origin}: accepted {accepted}, skipped {skipped}")
    db.commit()
    return accepted,skipped


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("provider",choices=["aws","azure","gcp"])
    parser.add_argument("alias")
    args = parser.parse_args()
    with database() as db:
        print("Accepted and skipped:",sync(db,args.provider,args.alias,datetime.now(timezone.utc)))
