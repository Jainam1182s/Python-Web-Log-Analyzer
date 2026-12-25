"""Private website connections. No dashboard session or plaintext agent key required."""
import hashlib
import json
from pathlib import Path
import secrets
import threading
import time

import agent
import backend
import monitor
import storage

LOCK = threading.RLock()
loaded = False
errors = []


def registry(host):
    return storage.DATA / "connections" / (hashlib.sha256(host.encode()).hexdigest()+".json")


def source_file(path):
    if (not path.is_absolute() or path.is_symlink() or not path.is_file()
            or path.suffix.lower() not in {".log", ".txt", ".jsonl"}):
        raise ValueError("Choose one regular .log, .txt or .jsonl file.")
    return path


def active(site):
    return not site.stop.is_set() and time.monotonic() < site.valid_until


def tick(site):
    if not active(site):
        return

    def deliver(delivery, rows):
        for row in rows:
            row.update(asset=site.host, criticality="standard")
        if not active(site):
            raise ValueError("Verification expired")
        if backend.save_batch(site.host, delivery, rows):
            site.dirty.set()

    if site.path:
        skipped, site.caught_up = agent.forward(source_file(site.path), site.host, None, None,
                                                 site.cursor, deliver=deliver)
        site.skipped += skipped
    if site.dirty.is_set() and time.monotonic() >= site.next_scan:
        site.dirty.clear()
        try:
            result = backend.summary(site.host)
            site.review = (result["analyzed"], len(result["findings"]))
            site.next_scan = time.monotonic()+3
        except Exception:
            site.dirty.set()
            raise


def watch(site):
    while not site.stop.is_set():
        try:
            tick(site)
            site.problem = False
        except Exception:
            site.problem = True
        site.stop.wait(5 if site.problem else 1 if site.caught_up or not active(site) else .01)


def activate(config, verified=False):
    host = config["host"]
    if monitor.domain("https://"+host) != host:
        raise ValueError()
    site = monitor.Site(host, config["proof"], "")
    site.digest = bytes.fromhex(config["digest"])
    if len(site.digest) != 32:
        raise ValueError()
    site.path = Path(config["path"]) if config["path"] else None
    site.cursor = storage.DATA / "agent" / (site.digest.hex()+".json")
    site.skipped = site.next_scan = 0
    site.caught_up = True
    site.review = None
    site.problem = False
    if verified and site.path:
        agent.start_at_end(site.path, host, site.cursor)
    if not verified:
        site.valid_until = 0
    if not site.path:
        backend.start()
    with monitor.LOCK:
        monitor.SITES[host] = site
    for target in (site.watch, lambda: watch(site)):
        threading.Thread(target=target, daemon=True).start()
    return site


def connect(host, proof, path=None):
    if monitor.domain("https://"+host) != host or not monitor.verified(host, proof):
        raise ValueError("Check your verification file and HTTPS address.")
    with LOCK:
        if host in monitor.SITES or registry(host).exists():
            raise ValueError("Disconnect this website before replacing its source.")
        key = secrets.token_urlsafe(32)
        config = dict(host=host, proof=proof, digest=hashlib.sha256(key.encode()).hexdigest(),
                      path=str(source_file(path)) if path else None)
        dest = registry(host)
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temp = dest.with_suffix(".tmp")
        temp.write_text(json.dumps(config), encoding="utf8")
        temp.replace(dest)
        try:
            activate(config, verified=True)
        except Exception:
            monitor.disconnect(host)
            dest.unlink(missing_ok=True)
            raise
        return None if path else key


def restore():
    global loaded
    with LOCK:
        if loaded:
            return
        for dest in (storage.DATA / "connections").glob("*.json"):
            try:
                config = json.loads(dest.read_text(encoding="utf8"))
                if dest != registry(config["host"]):
                    raise ValueError()
                activate(config)
            except (ValueError, TypeError, KeyError, AttributeError, OSError):
                errors.append(dest.name)
        loaded = True


def disconnect(host):
    with LOCK:
        registry(host).unlink(missing_ok=True)
        monitor.disconnect(host)
