"""Compare two finished disposable single-image imports without exposing case data."""

import argparse
import hashlib
import json
import re
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path

import duckdb


def manifest(folder, shared):
    with closing(sqlite3.connect((folder / "case.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        evidence = db.execute(
            "SELECT evidence_id,image_sha256,status,diagnostic FROM evidence"
        ).fetchall()
        assert len(evidence) == 1 and evidence[0][1] and evidence[0][2] in ("ready", "partial")
        parts = db.execute("""
            SELECT id,evidence_id,profile,diagnostic,slot,start_sector,byte_offset,
                   length_sectors,fs_type,description FROM partitions ORDER BY id
        """).fetchall()
        segments = []
        if db.execute("PRAGMA table_info(evidence_segments)").fetchone():
            segments = db.execute("""
                SELECT evidence_id,position,name,mounted,size,mtime_ns
                FROM evidence_segments ORDER BY evidence_id,position
            """).fetchall()
        files = Counter()
        for pid, inode, name, local, sha, size in db.execute("""
            SELECT partition_id,inode,original_path,local_path,sha256,size_bytes
            FROM extracted_files
        """):
            path = (folder / Path(local).relative_to("/case")).resolve()
            assert path.is_relative_to(folder) and path.stat().st_size == size
            with path.open("rb") as source:
                assert hashlib.file_digest(source, "sha256").hexdigest() == sha
            files[pid, inode, name, sha, size] += 1

        listings, calls, failures = Counter(), Counter(), Counter()
        extractions = Counter()
        elapsed = native = 0
        for tool, args, rc, sha, ms in db.execute("""
            SELECT tool_name,args_json,exit_code,output_sha256,duration_ms FROM audit_log
        """):
            if tool == "tsk_fs_fls":
                native += 1
                tool = "fls"
                args = json.dumps(json.loads(args)["reference_command"])
            calls[tool, rc] += 1
            if rc:
                # Counts alone cannot identify which source lost coverage.
                failures[tool, json.dumps(json.loads(args), sort_keys=True), rc, sha] += 1
            if tool == "icat":
                # Temporary parser inputs may be gone by the time intake ends.
                extractions[tuple(json.loads(args)), rc, sha] += 1
            if tool == "fls":
                cmd = tuple(json.loads(args))
                listings[cmd, rc, sha] += 1
                if cmd[1] == "-o":
                    elapsed += ms
        if shared:
            assert native > 0
            if db.execute("PRAGMA table_info(lab_output)").fetchone():
                assert not db.execute(
                    "SELECT 1 FROM directory_attempts WHERE audit_id IS NULL"
                ).fetchone()
                results = db.execute("""
                    SELECT r.output,l.output_sha256,a.command_json,l.args_json,a.partition_id,
                           l.evidence_id,l.exit_code,r.error
                    FROM directory_attempts a JOIN lab_output r ON a.id=r.attempt
                    JOIN audit_log l ON a.audit_id=l.id WHERE l.tool_name='tsk_fs_fls'
                """).fetchall()
            else:
                # Trials before the worker recorded directory starts.
                assert db.execute("SELECT count(*) FROM lab_attempt").fetchone()[0] == native
                results = db.execute("""
                    SELECT r.output,l.output_sha256,a.request,l.args_json,a.partition_id,
                           l.evidence_id,l.exit_code,r.error
                    FROM lab_attempt a JOIN lab_result r ON a.id=r.attempt
                    JOIN audit_log l ON r.audit=l.id WHERE l.tool_name='tsk_fs_fls'
                """).fetchall()
            assert len(results) == native
            for data, sha, request, args, pid, eid, rc, error in results:
                assert rc == 0 and error is None
                assert hashlib.sha256(data).hexdigest() == sha and request == args
                spec = json.loads(args)
                assert (pid, eid, spec["offset"]) in [(p[0], p[1], p[6]) for p in parts]
                assert spec["first_segment_sha256"] == evidence[0][1]
        else:
            assert native == 0
        print(folder.name, evidence[0][2], sum(files.values()), "files,", native,
              "native calls,", elapsed, "ms in individual listings,",
              sum(extractions.values()), "icat calls")
        return dict(evidence=evidence, segments=segments, partitions=parts, files=files,
                    listings=listings, calls=calls, failures=failures, extractions=extractions)


def explain(db, name, lhs, rhs):
    """Diagnostic only. Keep every raw mismatch in the failure report."""
    if name in {"lnk_entries", "jumplist_entries", "prefetch_entries"}:
        fields = "SourceCreated, SourceModified, SourceAccessed"
        projection = f"* EXCLUDE ({fields})"
    elif name == "registry_entries":
        fields = "run timestamps in PluginDetailFile"
        projection = r"""* REPLACE (regexp_replace(PluginDetailFile,
            '^(/case/parsed/p[0-9]+/registry/)[0-9]{14}/[0-9]{14}_',
            '\1RUN/RUN_') AS PluginDetailFile)"""
    else:
        return
    left, right = [sql.replace("SELECT *", "SELECT " + projection) for sql in (lhs, rhs)]
    for a, b in ((left, right), (right, left)):
        if db.execute(f"SELECT count(*) FROM ({a} EXCEPT ALL {b})").fetchone()[0]:
            return
    print(name, "matches only after setting aside", fields)


def compare(control, shared):
    baseline = manifest(control, False)
    candidate = manifest(shared, True)
    differences = [key for key in baseline if baseline[key] != candidate[key]]
    with duckdb.connect(config={"memory_limit": "1GB", "threads": 2}) as db:
        for alias, folder in (("oldcase", control), ("newcase", shared)):
            path = str(folder / "artifacts.duckdb").replace("'", "''")
            db.execute(f"ATTACH '{path}' AS {alias} (READ_ONLY)")
        old = db.execute("SHOW TABLES FROM oldcase").fetchall()
        assert old and old == db.execute("SHOW TABLES FROM newcase").fetchall()
        total = 0
        for (name,) in old:
            assert re.fullmatch("[a-zA-Z0-9_]+", name)
            lhs, rhs = [f'SELECT * FROM {alias}."{name}"' for alias in ("oldcase", "newcase")]
            assert db.execute(f"DESCRIBE {lhs}").fetchall() == db.execute(f"DESCRIBE {rhs}").fetchall()
            total += db.execute(f"SELECT count(*) FROM ({lhs})").fetchone()[0]
            changed = False
            for a, b in ((lhs, rhs), (rhs, lhs)):
                count = db.execute(f"SELECT count(*) FROM ({a} EXCEPT ALL {b})").fetchone()[0]
                if count:
                    changed = True
                    differences.append((name, count, "control" if a == lhs else "shared"))
            if changed:
                explain(db, name, lhs, rhs)
        print(len(old), "tables,", total, "control rows")
    if differences:
        raise SystemExit(f"Differences found: {differences}")
    print("All comparisons matched")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control", type=Path)
    parser.add_argument("shared", type=Path)
    inputs = parser.parse_args()
    compare(inputs.control.resolve(), inputs.shared.resolve())
