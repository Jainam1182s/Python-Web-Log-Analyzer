"""Forward authorized logs. Keep the agent key in SOC_AGENT_KEY, never in the URL."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import time

import httpx

from events import MAX_LINE, parse_log_line
from monitor import domain


def source_id(host, path):
    return hashlib.sha256((host+str(path.resolve())).encode()).hexdigest()


def start_at_end(path, host, state):
    state.parent.mkdir(parents=True, exist_ok=True)
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        cursor = dict(source=source_id(host, path), file=str((info.st_dev, info.st_ino)),
                      offset=info.st_size)
    state.write_text(json.dumps(cursor))


def forward(path, host, key, client, state, *, once=False, from_start=False, deliver=None):
    """A local delivery callback processes one batch. Network agents loop until stopped."""
    state.parent.mkdir(parents=True, exist_ok=True)
    source = source_id(host, path)
    cursor = json.loads(state.read_text()) if state.exists() else {}
    if cursor and cursor["source"] != source:
        raise ValueError("Use a separate checkpoint for each website and file")
    missing = 0
    while True:
        try:
            stream = path.open("rb")
        except FileNotFoundError:
            # A rotating server can briefly move the old file before creating its replacement.
            if once or deliver is not None or not cursor or missing >= 30:
                raise
            missing += 1
            time.sleep(1)
            continue
        missing = 0
        with stream:
            info = os.fstat(stream.fileno())
            identity = str((info.st_dev,info.st_ino))
            offset = cursor.get("offset",0 if from_start else info.st_size)
            if cursor and (cursor["file"] != identity or offset > info.st_size):
                offset = 0
            stream.seek(offset)
            chunks, size, skipped = [], 0, 0
            while len(chunks)+skipped < 100:
                begin = stream.tell()
                line = stream.readline(MAX_LINE+2)
                if not line:
                    break
                if len(line.rstrip(b"\r\n")) > MAX_LINE:
                    while line and not line.endswith(b"\n"):
                        line = stream.readline(MAX_LINE)
                    skipped += 1
                    continue
                if not line.endswith(b"\n") and not once:
                    stream.seek(begin)
                    break
                event = parse_log_line(line)
                if not event:
                    skipped += 1
                    continue
                content = json.dumps(event,ensure_ascii=False).encode()+b"\n"
                if len(content) > MAX_LINE:
                    skipped += 1
                    continue
                if size+len(content)>512*1024:
                    stream.seek(begin)
                    break
                chunks.append(content)
                size += len(content)
            end = stream.tell()
            caught_up = end >= info.st_size or end == offset
        if chunks:
            body = b"".join(chunks)
            delivery = hashlib.sha256(f"{source}:{identity}:{offset}:".encode()+body).hexdigest()
            if deliver is not None:
                deliver(delivery, [json.loads(line) for line in chunks])
            while deliver is None:
                try:
                    res = client.post(f"/v1/sites/{host}/events", content=body, headers={
                        "Authorization":"Bearer "+key, "X-Delivery-ID":delivery,
                        "Content-Type":"application/x-ndjson"})
                    if res.status_code < 500 and res.status_code != 429:
                        res.raise_for_status()
                        print(res.json(), flush=True)
                        break
                except httpx.TransportError:
                    pass
                if once:
                    raise RuntimeError("Delivery failed. Check receiver and retry.")
                time.sleep(5)
        if skipped:
            print(f"Skipped {skipped} invalid or oversized records",flush=True)
        current = dict(source=source,file=identity,offset=end)
        if cursor != current:
            temp = state.with_suffix(".tmp")
            temp.write_text(json.dumps(current))
            temp.replace(state)
            cursor = current
        if deliver is not None:
            return skipped, caught_up
        if end == offset:
            if once:
                return
            time.sleep(1)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("url")
    cli.add_argument("file",type=Path)
    cli.add_argument("--from-start",action="store_true",help="Include existing lines on first connection")
    cli.add_argument("--once",action="store_true",help="Process a closed file then exit")
    args = cli.parse_args()
    host = domain(args.url)
    key = os.getenv("SOC_AGENT_KEY")
    if not key:
        cli.error("Set SOC_AGENT_KEY for this session")
    endpoint = os.getenv("SOC_RECEIVER","http://127.0.0.1:8765")
    if endpoint != "http://127.0.0.1:8765":
        endpoint = "https://"+domain(endpoint)
    token = hashlib.sha256((endpoint+host+str(args.file.resolve())).encode()).hexdigest()
    checkpoint = Path(__file__).resolve().parent/"data"/"agent"/(token+".json")
    with httpx.Client(base_url=endpoint,trust_env=False,timeout=15,follow_redirects=False) as client:
        forward(args.file,host,key,client,checkpoint,once=args.once,from_start=args.from_start or args.once)
