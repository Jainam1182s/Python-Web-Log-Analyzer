"""Offline journal and identity recovery. Stop writers before creating a bundle."""
import argparse
from contextlib import closing
import hashlib
import hmac
from pathlib import Path
import sqlite3
import tempfile

import ops_store as store


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle,"sha256").hexdigest()


def copy_bundle(source, destination, *, restore=False):
    if Path(destination).is_symlink():
        raise ValueError("Destination cannot be a symbolic link")
    source, destination = Path(source).resolve(), Path(destination).resolve()
    if destination.exists() or source in destination.parents:
        raise ValueError("Choose a new folder outside the source")
    names = ("journal.db","access.db")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        stage = Path(temp)/"private"
        stage.mkdir(mode=0o700)
        if restore:
            # Authenticate the exact bytes in private staging before opening SQLite.
            import shutil
            for name in names:
                shutil.copyfile(source/name,stage/name)
            signature = store.sign("offline-bundle",*[digest(stage/n) for n in names])
            if not hmac.compare_digest(signature.encode(),(source/"bundle.sig").read_bytes()):
                raise ValueError("Unverified recovery bundle")
            with closing(sqlite3.connect(stage/"journal.db")) as db:
                db.row_factory = sqlite3.Row
                store.verify_journal(db)
                store.migrate(db)
        else:
            store.snapshot(source/"journal.db",stage/"journal.db")
            with closing(sqlite3.connect((source/"access.db").as_uri()+"?mode=ro",uri=True)) as db:
                with closing(sqlite3.connect(stage/"access.db")) as target:
                    db.backup(target)
        with closing(sqlite3.connect(stage/"access.db")) as db:
            if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                raise ValueError("Invalid access database")
            db.execute("DELETE FROM sessions")
            if restore:
                db.execute("UPDATE members SET disabled=1,credential=NULL")
            db.commit()
        if not restore:
            (stage/"bundle.sig").write_text(store.sign("offline-bundle",*[digest(stage/n) for n in names]),"ascii")
        stage.rename(destination)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=["backup","restore"])
    cli.add_argument("source",type=Path)
    cli.add_argument("destination",type=Path)
    args=cli.parse_args()
    copy_bundle(args.source,args.destination,restore=args.action=="restore")
    print("Verified separate copy. Keep configuration and evidence key separately. Review accounts before use.")
