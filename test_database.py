"""Integration check. Run only against a dedicated test database."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import closing

from collector import collect, recent
import large
import storage
from scenarios import identity_case


@unittest.skipUnless(os.getenv("SOC_DB_TEST")=="1", "Dedicated PostgreSQL test required")
class PostgresTests(unittest.TestCase):
    def test_storage(self):
        self.assertTrue(storage.remote())
        rows=identity_case().to_json(orient="records",lines=True,date_format="iso")
        self.assertEqual(collect(rows.splitlines(),batch=3),(7,0))
        self.assertEqual(recent().iloc[-1].action,"export")
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"sample.jsonl"
            path.write_text(rows,encoding="utf8")
            target,stats=large.analyze(path,batch=2)
            self.assertEqual(stats["findings"],3)
            self.assertIn(target,storage.saved(large.RUNS))
            with closing(storage.open_scan(target)) as db:
                for detail, in db.execute("SELECT detail FROM findings"):
                    item=json.loads(detail)
                    self.assertEqual(len(large.evidence(db,item)),item["events"])
            storage.review_history(target.stem,{"status":"Open"})
            storage.review_history(target.stem,{"status":"False positive"})
            self.assertEqual(len(storage.review_history(target.stem)),2)
            import backend
            site=target.stem+".example"
            records=[json.loads(line) for line in rows.splitlines()]
            self.assertEqual(backend.save_batch(site,"b"*64,records),1)
            self.assertEqual(backend.save_batch(site,"b"*64,records),0)
            self.assertEqual(len(backend.summary(site)["findings"]),3)
