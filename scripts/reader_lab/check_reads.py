"""Run offline in the worker against the read-only NIST fragmented NTFS image."""

import os
import sqlite3
import subprocess
import uuid
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from unittest.mock import patch

from dfworker.intake import run_intake
from compare import compare
from intake_trial import install, reader
from supervisor import DEADLINE
from journal import verify_image
import test_supervisor as faults

IMAGE = Path("/evidence/dfr-02-ntfs.dd")
PLAN = {"image_sha256": "57e6f37d3312ee4a113a6534a1ffcbd45ad3e0325a509442ac54ae632762d1ef"}


def trial(mode):
    case = Path("/case") / mode
    case.mkdir()
    job = str(uuid.uuid4())

    failure = {"cancel": InterruptedError, "cancel_blocked": InterruptedError,
               "stall": TimeoutError, "crash": RuntimeError}.get(mode)
    marker = case / mode

    @contextmanager
    def controlled(path, offset, check, *, timeout):
        if mode in ("cancel_blocked", "stall", "crash"):
            def poll():
                if mode == "cancel_blocked" and marker.exists():
                    (case / f".stop-{job}").touch()
                check()

            with reader(marker, offset, poll, timeout=timeout,
                        script=faults.__file__) as read:
                yield read
            return
        with reader(path, offset, check, timeout=timeout) as native:
            def read(inode):
                rc, data = native(inode)
                assert rc == 0 and data
                if mode == "cancel":
                    (case / f".stop-{job}").touch()
                if mode == "fallback":
                    return 1, b"partial native output"
                return rc, data
            yield read

    with ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, DFHARNESS_INTAKE_JOB=job))
        if mode != "control":
            stack.enter_context(patch("intake_trial.reader", controlled))
            install(stack, False, timeout=1 if mode == "stall" else DEADLINE)
        try:
            run_intake(IMAGE, case, mode)
        except Exception as exc:
            if failure is None or type(exc) is not failure:
                raise
        else:
            assert failure is None
    if marker.exists():
        faults.assert_reaped(marker)
    elif failure and mode != "cancel":
        raise AssertionError("Fault missed")
    with closing(sqlite3.connect(case / "case.sqlite")) as db:
        rows = db.execute("""
            SELECT l.tool_name,l.exit_code,l.output_sha256
            FROM directory_attempts d LEFT JOIN audit_log l ON l.id=d.audit_id
            ORDER BY d.id
        """).fetchall()
        status = db.execute("SELECT status FROM evidence").fetchone()[0]
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert all(tool for tool, _, _ in rows)
        if failure:
            assert status == "partial" and len(rows) == 1 and rows[0][:2] == ("tsk_fs_fls", 1)
            output, error = db.execute("SELECT output,error FROM lab_output").fetchone()
            assert output is None and failure.__name__ in error
        if mode == "fallback":
            assert status == "partial" and rows[0][:2] == ("tsk_fs_fls", 1)
            assert db.execute("SELECT output FROM lab_output").fetchone()[0] == b"partial native output"
    verify_image(IMAGE, PLAN)
    return rows


if __name__ == "__main__":
    if not __debug__ or not os.statvfs(IMAGE).f_flag & os.ST_RDONLY:
        raise RuntimeError("Require assertions and read-only evidence")
    if b"4.11.1" not in subprocess.check_output(["fls", "-V"]):
        raise RuntimeError("Unexpected Sleuth Kit version")
    verify_image(IMAGE, PLAN)
    cleanup = Path("/case/cleanup")
    cleanup.mkdir()
    faults.parent_death(cleanup)
    control = trial("control")
    assert control[0][:2] == ("fls", 0)
    trial("shared")
    compare(Path("/case/control"), Path("/case/shared"))
    assert trial("fallback")[1:] == control
    for mode in ("cancel", "stall", "crash", "cancel_blocked"):
        trial(mode)
    print("Verified native output, fallback audit, interruption handling and child cleanup")
