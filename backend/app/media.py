"""Cheap source checks for the examiner and every live worker mount."""

import hashlib
import json
import os
from pathlib import Path

from app import segments


def last_check(db, eid):
    row = db.execute(
        """SELECT id,timestamp_utc,exit_code,args_json FROM audit_log
           WHERE evidence_id=? AND tool_name='verify_image' ORDER BY id DESC LIMIT 1""",
        (eid,),
    ).fetchone()
    if not row:
        return None
    args = json.loads(row[3])
    return dict(
        id=row[0],
        timestamp_utc=row[1],
        exit_code=row[2],
        mtime_ns=args.get("mtime_ns") if isinstance(args, dict) else None,
        ctime_ns=args.get("ctime_ns") if isinstance(args, dict) else None,
    )


def stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise FileNotFoundError("Original file unavailable or linked")
    before = stamp(path.stat())
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if before != stamp(os.fstat(stream.fileno())) or before != stamp(path.stat()):
            raise OSError("File changed during verification")
    return actual, str(before[3]), str(before[4])


def inspect(db, source, mapping, check):
    """Return metadata state and validated mounts. Never hash during navigation."""
    host = Path(source["host_path"])
    if host.name != Path(source["image_path"]).name:
        return "changed", []
    try:
        if host.is_symlink() or not host.is_file():
            return "unavailable", []
        stat = host.stat()
        if stat.st_size != source["image_size_bytes"]:
            return "changed", []
        mounts = segments.mount_args(host, mapping)
    except OSError:
        return "unavailable", []
    except ValueError:
        return "changed", []
    if check and check["exit_code"]:
        return "verify", []
    expected = check and check["mtime_ns"]
    change = check and check["ctime_ns"]
    if not expected and db.execute("PRAGMA table_info(source_metadata)").fetchone():
        row = db.execute(
            "SELECT * FROM source_metadata WHERE evidence_id=?",
            (source["evidence_id"],),
        ).fetchone()
        if row:
            expected = row["mtime_ns"]
            change = row["ctime_ns"] if "ctime_ns" in row.keys() else None
    if not source["image_sha256"] or str(stat.st_mtime_ns) != expected:
        return "verify", []
    if change and str(stat.st_ctime_ns) != change:
        return "verify", []
    return "available", mounts
