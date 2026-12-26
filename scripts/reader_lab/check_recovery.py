"""Check full intake interruptions on an offline Windows test image.

Run from the repo root with PYTHONPATH=backend. Requires two NTFS directory
lookups early in intake and a fresh output folder outside the case library.
"""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import uuid
from contextlib import closing
from pathlib import Path

from app import segments
from app.review import partition_coverage
from app.intake_jobs import IntakeJobManager, RECOVERED_FULL


def hashes(image):
    values = []
    for path in segments.discover(image):
        with path.open("rb") as source:
            values.append(hashlib.file_digest(source, "sha256").hexdigest())
    return values


def snapshot(db):
    assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    assert not db.execute("PRAGMA foreign_key_check").fetchall()
    attempts = db.execute("""
        SELECT a.id, a.command_json, r.attempt, r.output, l.output_sha256, l.exit_code
        FROM directory_attempts a LEFT JOIN lab_output r ON r.attempt=a.id
        LEFT JOIN audit_log l ON l.id=a.audit_id
        WHERE json_type(a.command_json)='object' ORDER BY a.id
    """).fetchall()
    assert len(attempts) == 2
    first, unfinished = attempts
    assert first[0] == first[2] and first[5] == 0
    assert hashlib.sha256(first[3]).hexdigest() == first[4]
    assert unfinished[2:] == (None, None, None, None)
    audits = db.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
    assert sum(row[5] == "tsk_fs_fls" for row in audits) == 1
    return attempts, audits


def check(root, mode, job, mapping, expected):
    # Preserve the original database and any hot rollback journal together.
    copy = root / "cases" / mode
    shutil.copytree(root / mode / "snapshot", copy)
    path = copy / "case.sqlite"
    with closing(sqlite3.connect(path)) as db:
        before = snapshot(db)
        assert db.execute("SELECT image_sha256 FROM evidence").fetchone() == (expected[0],)
        if mapping:
            assert segments.load_manifest(db, "E001") == mapping
    for _ in range(2):
        manager = IntakeJobManager()
        assert manager.reconnect(mode) is None
        result = manager.get_job(job)
        assert result["status"] == "failed"
        assert result["error"] == ("Worker interrupted" if mode == "kill" else RECOVERED_FULL)
        assert result["result"]["diagnostic"] == result["error"]
        with closing(sqlite3.connect(path)) as db:
            assert db.execute("SELECT status FROM cases").fetchall() == [("partial",)]
            assert db.execute("SELECT status FROM evidence").fetchall() == [("partial",)]
            assert snapshot(db) == before
            db.row_factory = sqlite3.Row
            cid = db.execute("SELECT id FROM cases").fetchone()[0]
            parts = partition_coverage(db, cid, db.execute("SELECT * FROM partitions"))
            gaps = [(p["partition_id"], r) for p in parts for r in p.get("unfinished_reads", [])]
            assert len(gaps) == 1
            assert gaps[0][0] == json.loads(before[0][1][1])["partition"]
    print(mode, "recovered as partial,", len(before[1]), "audit rows preserved,",
          "one unresolved directory.", result["error"][:100], flush=True)


def run(root, image, tag):
    if not __debug__ or image.is_symlink() or not image.is_file():
        raise ValueError("Require assertions and a regular image")
    os.umask(0o077)
    root.mkdir(exist_ok=False)
    os.environ["DFHARNESS_CASES_DIR"] = str(root / "cases")
    mapping = segments.manifest(image)
    expected = hashes(image)
    (root / "segments.json").write_text(json.dumps(expected))
    for mode, code in (("kill", 137), ("full", 73)):
        folder = root / mode
        folder.mkdir()
        (folder / "snapshot").mkdir()
        (folder / "manifest").write_text(json.dumps(mapping))
        job = str(uuid.uuid4())
        args = [
            "docker", "run", "--rm", "--network", "none", "--memory=5g", "--cpus=5",
            "--name", "dfharness-intake-" + job, "--tmpfs", "/case:rw,noexec,size=320m",
            "--mount", f"type=bind,src={folder},dst=/report",
            "--mount", f"type=bind,src={Path(__file__).resolve().parents[2]}/worker/dfworker,dst=/opt/dfworker/dfworker,readonly",
            "--mount", f"type=bind,src={Path(__file__).resolve().parent},dst=/trial,readonly",
            "-e", "DFHARNESS_INTAKE_JOB=" + job, "-e", "LAB_MODE=" + mode,
            *segments.mount_args(image, mapping), tag, "sh", "-c", """
                cp /report/manifest "/case/.segments-$DFHARNESS_INTAKE_JOB" || exit 2
                python3 -B /trial/fault_trial.py intake "$@"
                rc=$?
                cp /case/case.sqlite* /report/snapshot/ || exit 3
                cp "/case/.storage-$DFHARNESS_INTAKE_JOB" /report/snapshot/ || exit 4
                exit "$rc"
            """, "trial", "--case-dir", "/case", "--case-name", mode,
            "--image", "/evidence/" + image.name, "--host-path", str(image),
        ]
        with (folder / "log").open("wb") as output:
            proc = subprocess.run(args, stdout=output, stderr=subprocess.STDOUT)
        assert hashes(image) == expected and segments.manifest(image) == mapping
        assert proc.returncode == code, (mode, proc.returncode)
        if mode == "full":
            assert b"Verified SQLITE_FULL" in (folder / "log").read_bytes()
        check(root, mode, job, mapping, expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--worker", default="dfharness-worker:latest")
    args = parser.parse_args()
    run(args.output.resolve(), args.image.absolute(), args.worker)
