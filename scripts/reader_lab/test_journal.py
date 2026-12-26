"""Offline journal checks with disposable input and no native library."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from journal import digest, journal, run, states


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "audit.sqlite"
        self.image = Path(folder.name) / "sample.dd"
        self.image.write_bytes(b"original")
        self.plan = dict(image_sha256=digest(b"original"), offset_bytes=0,
                         reader="fixture", inodes=["2", "3"])

    def test_wrong_input_and_concurrent_writer(self):
        with self.assertRaises(sqlite3.OperationalError):
            with journal(self.path, self.plan, resume=True):
                self.fail("Missing journal silently replaced")
        with journal(self.path, self.plan, resume=False) as db:
            with self.assertRaises(BlockingIOError):
                with journal(self.path, self.plan, resume=True):
                    self.fail("Second writer admitted")
            self.image.write_bytes(b"modified")
            with self.assertRaisesRegex(ValueError, "identity"):
                run(db, self.image, self.fail)
            self.assertEqual(states(db), ["pending", "pending"])
        for change in (dict(offset_bytes=512), dict(inodes=["3", "2"]), dict(reader="v2")):
            with self.assertRaisesRegex(ValueError, "Different"):
                with journal(self.path, self.plan | change, resume=True):
                    self.fail("Plan changed")

    def test_post_read_mismatch_disqualifies_the_journal(self):
        def changed(_):
            self.image.write_bytes(b"modified")
            return 0, b"suspect"

        with journal(self.path, self.plan, resume=False) as db:
            with self.assertRaisesRegex(ValueError, "identity"):
                run(db, self.image, changed)
        self.image.write_bytes(b"original")
        with journal(self.path, self.plan, resume=True) as db:
            with self.assertRaisesRegex(ValueError, "prior batch"):
                run(db, self.image, self.fail)

    def test_changed_output_blocks_resume(self):
        with journal(self.path, self.plan, resume=False) as db:
            run(db, self.image, lambda n: (0, n.encode()))
            with db:
                db.execute("UPDATE outcome SET output=x'00' WHERE attempt_id=1")
        with journal(self.path, self.plan, resume=True) as db:
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                run(db, self.image, self.fail)

    def test_errors_and_partial_output_remain_in_history(self):
        def read(n):
            if n == "2":
                return 1, b"partial"
            raise OSError("output unavailable")

        with journal(self.path, self.plan, resume=False) as db:
            with self.assertRaises(OSError):
                run(db, self.image, read)
            self.assertEqual(states(db), ["failed", "error"])
        with journal(self.path, self.plan, resume=True) as db:
            self.assertEqual(run(db, self.image, lambda _: (0, b"")), ["returned"] * 2)
            self.assertEqual(db.execute(
                "SELECT status,output FROM outcome ORDER BY attempt_id"
            ).fetchall(), [
                ("failed", b"partial"), ("error", None), ("returned", b""), ("returned", b""),
            ])
