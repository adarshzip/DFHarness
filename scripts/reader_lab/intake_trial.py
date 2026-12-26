"""Disposable single-source intake. Only run in an isolated lab worker."""

import json
import os
import re
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path

from dfworker import cli
from dfworker.audit import AuditedRunner, CommandResult, sha256_bytes, utc_now_iso
from dfworker.storage import check_space
from trial import reader


def install(stack, fault):
    original = AuditedRunner.run
    readers = {}

    def execute(self, tool_name, cmd, *args, **kwargs):
        if (self.initiator != "intake" or tool_name != "fls" or args or kwargs
                or len(cmd) not in (4, 5) or cmd[:2] != ["fls", "-o"]
                or not cmd[2].isdigit()):
            return original(self, tool_name, cmd, *args, **kwargs)
        db = self.conn
        part = db.execute(
            """SELECT p.id, p.byte_offset, e.image_sha256 FROM partitions p
               JOIN evidence e USING(evidence_id)
               WHERE p.evidence_id=? AND p.start_sector=? AND p.fs_type='NTFS'
               AND e.image_path=?""", (self.evidence_id, int(cmd[2]), cmd[3])
        ).fetchall()
        inode = cmd[4] if len(cmd) == 5 else "5"
        if (len(part) != 1 or part[0][1] != int(cmd[2]) * 512
                or not re.fullmatch(r"[0-9]+(?:-[0-9]+){0,2}", inode)):
            return original(self, tool_name, cmd, *args, **kwargs)
        pid, offset, digest = part[0]
        path = Path(cmd[3])
        if not os.statvfs(path).f_flag & os.ST_RDONLY:
            raise RuntimeError("Evidence must be read-only")
        self.check_cancelled()
        check_space(self.intake_dir)
        started = utc_now_iso()
        spec = json.dumps(dict(reference_command=cmd, partition=pid, offset=offset,
                               inode=inode, first_segment_sha256=digest,
                               version="4.11.1", flags=12, walk=3, skew=0, prefix=None))
        with db:
            db.execute("""CREATE TABLE IF NOT EXISTS lab_attempt (
                id INTEGER PRIMARY KEY, partition_id INTEGER REFERENCES partitions(id),
                started TEXT NOT NULL, request TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS lab_result (
                attempt INTEGER PRIMARY KEY REFERENCES lab_attempt(id),
                audit INTEGER UNIQUE REFERENCES audit_log(id), recorded TEXT NOT NULL,
                output BLOB, error TEXT)""")
            aid = db.execute("INSERT INTO lab_attempt VALUES(NULL,?,?,?)",
                             (pid, started, spec)).lastrowid
        start = time.monotonic_ns()
        error = None
        try:
            if pid not in readers:
                readers[pid] = stack.enter_context(reader(path, offset))
            rc, data = readers[pid](inode)
            if fault:
                raise InterruptedError("Lab interruption before directory commit")
            self.check_cancelled()
        except Exception as exc:
            rc, data, error = 1, None, exc
        elapsed = (time.monotonic_ns() - start) // 1_000_000
        if error is not None:
            details = json.loads(spec)
            details["hash_basis"] = "exception text, no listing committed"
            spec = json.dumps(details)
        sha = sha256_bytes(data if data is not None else repr(error).encode())
        with db:
            audit = db.execute("""INSERT INTO audit_log (
                case_id,evidence_id,timestamp_utc,initiator,tool_name,command_line,
                args_json,exit_code,output_sha256,duration_ms)
                VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (self.case_id, self.evidence_id, started, self.initiator, "tsk_fs_fls",
                 f"tsk_fs_fls partition={pid} inode={inode}", spec, rc, sha, elapsed)
            ).lastrowid
            db.execute("INSERT INTO lab_result VALUES (?,?,?,?,?)",
                       (aid, audit, utc_now_iso(), data, repr(error) if error else None))
        if error:
            raise error
        check_space(self.intake_dir)
        return CommandResult(audit, rc, data, b"", sha, elapsed)

    AuditedRunner.run = execute
    stack.callback(setattr, AuditedRunner, "run", original)


if __name__ == "__main__":
    mode = os.environ.get("LAB_MODE")
    if mode not in ("shared", "fault") or Path("/case/case.sqlite").exists():
        raise RuntimeError("Require a fresh, disposable case")
    if b"4.11.1" not in subprocess.check_output(["fls", "-V"]):
        raise RuntimeError("Unexpected Sleuth Kit version")
    with ExitStack() as stack:
        install(stack, mode == "fault")
        cli.main()
