"""Exercise the comparison against small disposable cases."""

import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import duckdb

from compare import compare


def sample(folder, shared):
    folder.mkdir()
    raw = b"directory"
    (folder / "export").write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()
    with closing(sqlite3.connect(folder / "case.sqlite")) as db:
        db.executescript("""
            CREATE TABLE evidence(evidence_id,image_sha256,status,diagnostic);
            INSERT INTO evidence VALUES('E001','hash','partial','probe failed');
            CREATE TABLE partitions(id,evidence_id,profile,diagnostic,slot,start_sector,
                                    byte_offset,length_sectors,fs_type,description);
            INSERT INTO partitions VALUES(1,'E001','storage','','1',20,10240,20,'NTFS','');
            CREATE TABLE extracted_files(partition_id,inode,original_path,local_path,sha256,size_bytes);
            CREATE TABLE audit_log(id,tool_name,args_json,exit_code,output_sha256,duration_ms,evidence_id);
            CREATE TABLE lab_attempt(id,partition_id,request);
            CREATE TABLE lab_result(attempt,audit,output,error);
        """)
        db.execute("INSERT INTO extracted_files VALUES(1,'7','file','/case/export',?,?)", (sha, len(raw)))
        cmd = ["fls", "-o", "20", "image"]
        tool, args = "fls", json.dumps(cmd)
        if shared:
            tool = "tsk_fs_fls"
            args = json.dumps(dict(reference_command=cmd, offset=10240, first_segment_sha256="hash"))
            db.execute("INSERT INTO lab_attempt VALUES(1,1,?)", (args,))
            db.execute("INSERT INTO lab_result VALUES(1,1,?,NULL)", (raw,))
        db.execute("INSERT INTO audit_log VALUES(1,?,?,0,?,1,'E001')", (tool, args, sha))
        db.commit()
    with duckdb.connect(str(folder / "artifacts.duckdb")) as db:
        db.execute("CREATE TABLE records AS SELECT * FROM (VALUES (1),(1),(2)) AS t(id)")


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.control = Path(tmp.name).resolve() / "control"
        self.shared = self.control.parent / "shared"
        sample(self.control, False)
        sample(self.shared, True)

    def test_equal_counts_but_different_duplicates(self):
        compare(self.control, self.shared)
        with duckdb.connect(str(self.shared / "artifacts.duckdb")) as db:
            db.execute("UPDATE records SET id=3-id")
        with self.assertRaisesRegex(SystemExit, "records"):
            compare(self.control, self.shared)

    def test_parser_run_paths_still_fail_strict_comparison(self):
        for folder, stamp in ((self.control, "20251120160000"), (self.shared, "20251120170000")):
            with duckdb.connect(str(folder / "artifacts.duckdb")) as db:
                db.execute("CREATE TABLE registry_entries(PluginDetailFile VARCHAR)")
                db.execute("INSERT INTO registry_entries VALUES (?)",
                           [f"/case/parsed/p1/registry/{stamp}/{stamp}_details.csv"])
        with self.assertRaisesRegex(SystemExit, "registry_entries"):
            compare(self.control, self.shared)

    def test_same_error_count_different_source(self):
        for folder, inode in ((self.control, "2"), (self.shared, "3")):
            with closing(sqlite3.connect(folder / "case.sqlite")) as db:
                db.execute("INSERT INTO audit_log VALUES(2,'application_source',?,1,'hash',1,'E001')",
                           (json.dumps({"inode": inode}),))
                db.commit()
        with self.assertRaisesRegex(SystemExit, "failures"):
            compare(self.control, self.shared)

    def test_changed_temporary_input(self):
        for folder, digest in ((self.control, "original"), (self.shared, "changed")):
            with closing(sqlite3.connect(folder / "case.sqlite")) as db:
                db.execute("INSERT INTO audit_log VALUES(2,'icat',?,0,?,1,'E001')",
                           (json.dumps(["icat", "image", "8"]), digest))
                db.commit()
        with self.assertRaisesRegex(SystemExit, "extractions"):
            compare(self.control, self.shared)

    def test_changed_segment(self):
        for folder, size in ((self.control, 10), (self.shared, 15)):
            with closing(sqlite3.connect(folder / "case.sqlite")) as db:
                db.execute("CREATE TABLE evidence_segments(evidence_id,position,name,mounted,size,mtime_ns)")
                db.execute("INSERT INTO evidence_segments VALUES('E001',2,'x.E02','x.E02',?,0)", (size,))
                db.commit()
        with self.assertRaisesRegex(SystemExit, "segments"):
            compare(self.control, self.shared)

    def test_changed_warning(self):
        with closing(sqlite3.connect(self.shared / "case.sqlite")) as db:
            db.execute("UPDATE evidence SET diagnostic=''")
            db.commit()
        with self.assertRaisesRegex(SystemExit, "evidence"):
            compare(self.control, self.shared)

    def test_changed_bytes_same_size(self):
        (self.shared / "export").write_bytes(b"Directory")
        with self.assertRaises(AssertionError):
            compare(self.control, self.shared)
