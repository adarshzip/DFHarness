"""Single-writer lab journal for a fixed list of directory reads on a raw image."""

import datetime
import fcntl
import hashlib
import json
import os
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def digest(data):
    return hashlib.sha256(data).hexdigest()


@contextmanager
def journal(path: Path, plan: dict, *, resume: bool):
    # A second process must never classify an active read as interrupted.
    with path.with_suffix(".lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not resume:
            path.touch(mode=0o600, exist_ok=False)
        spec = json.dumps(plan, sort_keys=True)
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)) as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("PRAGMA synchronous=EXTRA")
            if not resume:
                db.executescript("""
                    BEGIN;
                    CREATE TABLE batch (spec TEXT NOT NULL, created TEXT NOT NULL);
                    CREATE TABLE invalidation (recorded TEXT NOT NULL, reason TEXT NOT NULL);
                    CREATE TABLE attempt (
                        id INTEGER PRIMARY KEY, slot INTEGER NOT NULL,
                        inode TEXT NOT NULL, started TEXT NOT NULL
                    );
                    CREATE TABLE outcome (
                        attempt_id INTEGER PRIMARY KEY REFERENCES attempt(id),
                        recorded TEXT NOT NULL, elapsed_ns INTEGER,
                        status TEXT NOT NULL, rc INTEGER, output BLOB,
                        sha256 TEXT, error TEXT
                    );
                """)
                with db:
                    db.execute("INSERT INTO batch VALUES (?,?)", (spec, utc()))
            if db.execute("SELECT spec FROM batch").fetchall() != [(spec,)]:
                raise ValueError("Different evidence, reader or request plan")
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or list(
                db.execute("PRAGMA foreign_key_check")
            ):
                raise ValueError("Damaged journal")
            yield db


def states(db):
    """An unmatched start is unresolved. A missing attempt is still pending."""
    plan = json.loads(db.execute("SELECT spec FROM batch").fetchone()[0])
    result = ["pending"] * len(plan["inodes"])
    rows = db.execute("""
        SELECT slot, inode, status, rc, output, sha256
        FROM attempt LEFT JOIN outcome ON attempt.id=outcome.attempt_id ORDER BY id
    """)
    for slot, inode, status, rc, output, sha in rows:
        if not 0 <= slot < len(result) or inode != plan["inodes"][slot]:
            raise ValueError("Unexpected directory")
        if result[slot] == "returned":
            raise ValueError("Repeated completed read")
        if output is not None and digest(output) != sha:
            raise ValueError("Listing hash mismatch")
        if status == "returned" and (rc != 0 or output is None):
            raise ValueError("Invalid completion")
        result[slot] = status or "unresolved"
    return result


def verify_image(image: Path, plan):
    with image.open("rb") as source:
        sha = hashlib.sha256()
        for block in iter(lambda: source.read(1024 * 1024), b""):
            sha.update(block)
        if sha.hexdigest() != plan["image_sha256"] or not os.path.samefile(source.fileno(), image):
            raise ValueError("Image identity mismatch")


def run(db, image: Path, read):
    """Retry incomplete work once per invocation. Never overwrite a prior attempt."""
    plan = json.loads(db.execute("SELECT spec FROM batch").fetchone()[0])
    verify_image(image, plan)
    if db.execute("SELECT 1 FROM invalidation").fetchone():
        raise ValueError("Image changed during a prior batch. Start a new journal.")
    previous = states(db)
    with db:
        db.execute("""
            INSERT INTO outcome (attempt_id, recorded, status, error)
            SELECT id, ?, 'interrupted', 'No committed outcome at recovery'
            FROM attempt WHERE id NOT IN (SELECT attempt_id FROM outcome)
        """, (utc(),))
    for slot, inode in enumerate(plan["inodes"]):
        if previous[slot] == "returned":
            continue
        with db:
            aid = db.execute(
                "INSERT INTO attempt(slot,inode,started) VALUES (?,?,?)", (slot, inode, utc())
            ).lastrowid
        start = time.monotonic_ns()
        try:
            rc, data = read(inode)
        except Exception as exc:
            with db:
                db.execute(
                    "INSERT INTO outcome(attempt_id,recorded,elapsed_ns,status,error) VALUES (?,?,?,?,?)",
                    (aid, utc(), time.monotonic_ns() - start, "error", repr(exc)),
                )
            raise
        # Keep the commit outside the reader exception handler. A failed commit
        # leaves the start unresolved and must stop the batch immediately.
        with db:
            db.execute(
                "INSERT INTO outcome VALUES (?,?,?,?,?,?,?,?)",
                (aid, utc(), time.monotonic_ns() - start, "returned" if rc == 0 else "failed",
                 rc, data, digest(data), None),
            )
    try:
        verify_image(image, plan)
    except (ValueError, OSError) as exc:
        with db:
            db.execute("INSERT INTO invalidation VALUES (?,?)", (utc(), repr(exc)))
        raise
    return states(db)
