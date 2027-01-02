"""Server-side journal snapshots. Only complete, verified copies become visible."""
from contextlib import closing
import hashlib
import hmac
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time

import ops_store as store

IDENTIFIER = re.compile(r"[0-9]{10}-[0-9a-f]{16}")
busy = threading.Lock()


class StorageFull(Exception):
    """Keep space available for new events."""


def area(name):
    root = store.ROOT / name
    if root.resolve() != store.ROOT.resolve() / name:
        raise ValueError("Unexpected storage location")
    return root


def regular(path):
    return path.is_file() and path.resolve() == path.parent.resolve() / path.name


def backup_dir(identifier):
    if not IDENTIFIER.fullmatch(identifier):
        raise ValueError("Unknown backup")
    root = area("backups")
    folder = root / identifier
    if (folder.resolve() != root.resolve() / identifier or
            not regular(folder / "journal.db") or not regular(folder / "journal.sig")):
        raise ValueError("Backup unavailable")
    return folder


def catalog():
    root = area("backups")
    result = []
    if root.exists():
        for folder in root.iterdir():
            if not IDENTIFIER.fullmatch(folder.name):
                continue
            try:
                file = backup_dir(folder.name) / "journal.db"
                result.append(dict(id=folder.name, created=int(folder.name[:10]), size=file.stat().st_size))
            except (ValueError, OSError):
                continue
    return sorted(result, key=lambda item: (item["created"], item["id"]), reverse=True)


def seal(path, identifier):
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return store.sign("operations-snapshot-v1", identifier, digest)


def create(source_id=None):
    """A restore copies bytes to private staging before checking the seal and opening SQLite."""
    restore = source_id is not None
    folder = backup_dir(source_id) if restore else store.ROOT
    source = folder / "journal.db"
    root = area("recovered" if restore else "backups")
    root.mkdir(mode=0o700, exist_ok=True)
    required = source.stat().st_size
    if not restore:
        wal = folder / "journal.db-wal"
        if wal.exists():
            required += wal.stat().st_size
    if shutil.disk_usage(root).free < required + 64 * 1024 * 1024:
        raise StorageFull()
    identifier = f"{int(time.time())}-{secrets.token_hex(8)}"
    with tempfile.TemporaryDirectory(dir=root, prefix=".pending-") as tmp:
        stage = Path(tmp) / "copy"
        stage.mkdir(mode=0o700)
        dbfile = stage / "journal.db"
        if restore:
            shutil.copyfile(source, dbfile)
            expected = (folder / "journal.sig").read_bytes()
            if not hmac.compare_digest(expected, seal(dbfile, source_id).encode("ascii")):
                raise ValueError("Invalid backup seal")
        else:
            store.snapshot(source, dbfile)
            (stage / "journal.sig").write_text(seal(dbfile, identifier), encoding="ascii")
        with closing(sqlite3.connect(dbfile.resolve().as_uri()+"?mode=ro&immutable=1", uri=True)) as db:
            db.row_factory = sqlite3.Row
            if restore:
                store.verify_journal(db)
            counts = dict(events=db.execute("SELECT count(*) FROM events").fetchone()[0],
                          alerts=db.execute("SELECT count(*) FROM alerts").fetchone()[0],
                          reviews=db.execute("SELECT count(*) FROM reviews").fetchone()[0])
            recent = [dict(row) for row in db.execute(
                "SELECT id,priority,status FROM alerts ORDER BY id DESC LIMIT 5")] if restore else []
        size = dbfile.stat().st_size
        stage.rename(root / identifier)
    return dict(id=identifier, created=int(identifier[:10]), size=size, counts=counts, recent=recent,
                location=f"{root.name}/{identifier}/journal.db")


def scheduled(hours):
    """Single worker. Keep seven automatically created, sealed snapshots."""
    if not hours:
        return
    now=int(time.time())
    with store.database() as db:
        status=store.get(db,"automatic_backup",{})
    last=status.get("last",0)
    if (last and now-last<hours*3600) or now<status.get("retry",0):
        return
    try:
        item=create()
        identifier=item["id"]
        folder=backup_dir(identifier)
        (folder/"automatic.sig").write_text(store.sign("auto",identifier),"ascii")
        managed=[]
        for entry in catalog():
            path=backup_dir(entry["id"])
            marker=path/"automatic.sig"
            if regular(marker) and hmac.compare_digest(marker.read_bytes(),store.sign("auto",path.name).encode()):
                managed.append(path)
        for path in managed[7:]:
            if path==folder:
                continue
            for name in ("automatic.sig","journal.sig","journal.db"):
                (path/name).unlink()
            path.rmdir()
        status={"last":now,"id":identifier}
        message="Automatic backup verified / "+identifier
    except (OSError,ValueError,KeyError,RuntimeError,sqlite3.Error,StorageFull) as exc:
        status=dict(status,retry=now+900,error=type(exc).__name__)
        message="Automatic backup failed / "+type(exc).__name__
    with store.database() as db:
        store.put(db,"automatic_backup",status)
        store.audit(db,"worker",message)


def run_schedule(hours):
    while True:
        try:
            scheduled(hours)
        except (OSError,sqlite3.Error,ValueError):
            import logging
            logging.error("Cannot access automatic backup state")
        time.sleep(60)
