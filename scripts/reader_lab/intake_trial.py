"""Disposable single-source intake. Only run in an isolated lab worker."""

import os
import re
import subprocess
import time
from contextlib import ExitStack
from pathlib import Path

from dfworker import cli
from dfworker.audit import AuditedRunner, CommandResult, sha256_bytes, utc_now_iso
from dfworker.storage import check_space
from supervisor import DEADLINE, MAX_BYTES, reader


def install(stack, fault, *, timeout=DEADLINE):
    original = AuditedRunner.run
    readers = {}
    disabled = set()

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
        if pid != self.intake_partition_id or pid in disabled:
            return original(self, tool_name, cmd)
        path = Path(cmd[3])
        if not os.statvfs(path).f_flag & os.ST_RDONLY:
            raise RuntimeError("Evidence must be read-only")
        self.check_cancelled()
        check_space(self.intake_dir)
        started = utc_now_iso()
        spec = dict(reference_command=cmd, partition=pid, offset=offset,
                    inode=inode, first_segment_sha256=digest, version="4.11.1",
                    timeout_seconds=timeout, max_bytes=MAX_BYTES,
                    flags=12, walk=3, skew=0, prefix=None)
        db.execute("""CREATE TABLE IF NOT EXISTS lab_output (
            attempt INTEGER PRIMARY KEY REFERENCES directory_attempts(id),
            output BLOB, error TEXT)""")
        attempt = self.begin_directory(spec, started)
        start = time.monotonic_ns()
        error = None
        try:
            if pid not in readers:
                readers[pid] = stack.enter_context(
                    reader(path, offset, self.check_cancelled, timeout=timeout)
                )
            rc, data = readers[pid](inode)
            if fault:
                raise InterruptedError("Lab interruption before directory commit")
            self.check_cancelled()
        except Exception as exc:
            rc, data, error = 1, None, exc
        elapsed = (time.monotonic_ns() - start) // 1_000_000
        if error is not None:
            spec["hash_basis"] = "exception text, no listing committed"
        payload = data if data is not None else repr(error).encode()
        # The raw lab snapshot, audit and attempt link must commit together.
        with db:
            db.execute("INSERT INTO lab_output VALUES (?,?,?)",
                       (attempt, data, repr(error) if error else None))
            audit = self.record_custom(
                "tsk_fs_fls", f"tsk_fs_fls partition={pid} inode={inode}", spec,
                rc, payload, elapsed, directory_attempt=attempt,
            )
        if error is not None:
            raise error
        check_space(self.intake_dir)
        if rc:
            # Only a library return code permits a retry. Preserve the failed
            # audit and stop using this session, even if the CLI succeeds.
            disabled.add(pid)
            return original(self, tool_name, cmd)
        return CommandResult(audit, rc, data, b"", sha256_bytes(data), elapsed)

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
