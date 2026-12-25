"""Independent, outbound-only local detector. No listener or remote commands."""
import argparse
from getpass import getpass
import json
import os
from pathlib import Path
import re
from contextlib import contextmanager
import time

import httpx
from cryptography.fernet import Fernet

import agent
from analyzer import detect, prepare_events
from connections import source_file
from events import frame
from monitor import domain
from summaries import summarize

HOME = Path.home()/".web-log-analyzer"
DAY = 86400


def vault():
    HOME.mkdir(mode=0o700, exist_ok=True)
    path = HOME/"device.key"
    if os.name == "nt":
        import win32crypt
    elif HOME.stat().st_mode & 0o077 or HOME.stat().st_uid != os.getuid():
        raise PermissionError("Use a private agent directory with mode 700")
    if not path.exists():
        key = Fernet.generate_key()
        with path.open("xb") as out:
            out.write(win32crypt.CryptProtectData(key, "SOC", None, None, None, 1)
                      if os.name == "nt" else key)
    key = path.read_bytes()
    return Fernet(win32crypt.CryptUnprotectData(key, None, None, None, 1)[1] if os.name == "nt" else key)


def save(name, value):
    temp = HOME/(name+".tmp")
    temp.write_bytes(vault().encrypt(json.dumps(value).encode()))
    temp.replace(HOME/name)


def read(name, default=None):
    path = HOME/name
    return json.loads(vault().decrypt(path.read_bytes())) if path.exists() else default


def configure(path):
    source_file(path)
    vault()
    if (HOME/"source").exists():
        raise ValueError("Stop the agent and use erase before changing sources.")
    agent.start_at_end(path, "local", HOME/"cursor")
    save("source", str(path))


def snapshot():
    data = read("window", {})
    cutoff = time.time()-DAY
    return [item for item in data.get("batches", []) if item[0] > cutoff]


def collect():
    path = source_file(Path(read("source")))
    def receive(delivery, rows):
        batches = snapshot()
        if batches and batches[-1][1] == delivery:
            return
        batches.append([int(time.time()), delivery, rows])
        size = sum(len(batch[2]) for batch in batches)
        while size > 10000:
            size -= len(batches.pop(0)[2])
        save("window", {"batches": batches})

    return agent.forward(path, "local", None, None, HOME/"cursor", deliver=receive)


def scan():
    batches = snapshot()
    rows = [row for _, _, group in batches for row in group]
    data, _ = prepare_events(frame(rows))
    findings = detect(data, varied_paths=True)
    save("window", {"batches": batches})
    save("review", dict(checked=int(time.time()), counts=summarize(findings),
                        detailed=summarize(findings, True)))
    return findings


def transmit(client):
    target = read("pair")
    if not target:
        return "Local only"
    review = read("review")
    if not review or time.time()-review["checked"] > 90:
        return "Stale scan · sharing paused"
    body = review["detailed" if target["categories"] else "counts"]
    # Rebuild a fixed path and never process redirects or response commands.
    origin = "https://"+domain(target["origin"])
    with client.stream("POST", origin+"/api/snapshot", json=body,
                       headers={"Authorization":"Bearer "+target["token"]},
                       follow_redirects=False) as response:
        if response.status_code == 204:
            return "Summary delivered"
        return "Sharing paused · check pairing and service"


@contextmanager
def exclusive():
    vault()
    with (HOME/"worker.lock").open("a+b") as handle:
        handle.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def run():
    if not read("source"):
        raise ValueError("Run setup first.")
    due = send = heartbeat = purge = 0
    changed = True
    sharing = "Local only"
    skipped = 0
    with httpx.Client(timeout=8, trust_env=False) as client:
        while True:
            try:
                if time.monotonic() >= purge:
                    save("window", {"batches": snapshot()})
                    purge = time.monotonic()+60
                previous = (HOME/"cursor").read_bytes()
                invalid, idle = collect()
                skipped += invalid
                changed |= previous != (HOME/"cursor").read_bytes()
                now = time.monotonic()
                if now >= due and (changed or now >= send):
                    scan()
                    due, changed = now+3, False
                if now >= send:
                    try:
                        sharing = transmit(client)
                    except httpx.HTTPError:
                        sharing = "Offline · local detection continues"
                    send = now+60
                if now >= heartbeat:
                    heartbeat = now+5
                    save("health", dict(time=int(time.time()), state=sharing, skipped=skipped))
                time.sleep(1 if idle else .05)
            except OSError:
                print("Check source and local storage. Retrying in five seconds.", flush=True)
                time.sleep(5)


def display():
    import streamlit as st
    status = read("health", {})
    if time.time()-status.get("time", 0) > 30:
        st.warning("Waiting for the private agent. Any visible events are from its saved window.")
    else:
        st.text(f'{status["state"]} · {status["skipped"]} lines skipped')
    if not read("pair"):
        st.caption("Sharing disabled")
    else:
        with st.expander("Sharing preview"):
            target = read("pair")
            if not target:
                st.stop()
            st.text(target["origin"])
            st.json(read("review", {}).get("detailed" if target["categories"] else "counts", {}))
    return frame([row for _, _, group in snapshot() for row in group])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=["setup", "run", "preview", "pair", "unpair", "erase"])
    action = cli.parse_args().action
    if action == "setup":
        if os.name == "nt":
            from large_ui import choose_local
            files = choose_local()
            if len(files) != 1:
                cli.error("Choose one file")
            path = files[0]
        else:
            path = Path(input("Authorized log path: ")).expanduser().absolute()
        configure(path)
        print("Ready. Start the private agent with the run command.")
    elif action == "run":
        with exclusive():
            run()
    elif action == "unpair":
        (HOME/"pair").unlink(missing_ok=True)
        print("Sharing disabled. Revoke the credential in the team portal too.")
    elif action == "erase":
        if input("Stop the worker first. Type ERASE to clear local agent state: ") == "ERASE":
            with exclusive():
                for name in ("pair", "review", "window", "cursor", "source", "health", "device.key"):
                    (HOME/name).unlink(missing_ok=True)
    else:
        review = read("review")
        if not review or not read("source"):
            cli.error("Complete setup and run the agent first.")
        if action == "preview":
            print(json.dumps(review, indent=2))
            return
        origin = "https://"+domain(input("Trusted team portal HTTPS address: "))
        categories = input("Include rule numbers? [y/N] ").lower() == "y"
        print(origin, review["detailed" if categories else "counts"])
        print("One summary per minute. The service also sees your connection IP and arrival time.")
        if input("Type SHARE to consent: ") != "SHARE":
            return
        token = getpass("Paste the matching agent credential: ").strip()
        if not re.fullmatch(r"[0-9a-f]{32}\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}", token):
            cli.error("Invalid credential format")
        save("pair", dict(origin=origin, token=token, categories=categories))


if __name__ == "__main__":
    main()
