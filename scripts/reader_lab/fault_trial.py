"""Inject a failure into the second shared NTFS listing in a disposable intake."""

import errno
import os
import signal
import sqlite3
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

from intake_trial import AuditedRunner, cli, install


def fill_case():
    # Refuse to fill anything except the small test tmpfs.
    case = Path("/case")
    info = os.statvfs(case)
    if info.f_blocks * info.f_frsize > 384 << 20 or not any(
        line.split()[4] == "/case" and " - tmpfs " in line
        for line in Path("/proc/self/mountinfo").read_text().splitlines()
    ):
        raise RuntimeError("Expected a private case tmpfs")
    with (case / "lab-fill").open("xb", buffering=0) as stream:
        try:
            block = bytes(65536)
            while stream.write(block):
                pass
        except OSError as exc:
            if exc.errno != errno.ENOSPC:
                raise
    if os.statvfs(case).f_bavail:
        raise RuntimeError("Case volume still has free blocks")


def inject(stack, mode):
    original = AuditedRunner.run

    def execute(self, tool_name, cmd, *args, **kwargs):
        db = self.conn
        if tool_name == "fls" and cmd[1] == "-o" and db.execute(
            "SELECT count(*) FROM audit_log WHERE tool_name='tsk_fs_fls'"
        ).fetchone()[0] == 1:
            if mode == "kill":
                db.create_function("lab_stop", 0, lambda: os.kill(os.getpid(), signal.SIGKILL))
                db.execute("""CREATE TEMP TRIGGER lab_stop AFTER INSERT ON audit_log
                            WHEN NEW.tool_name='tsk_fs_fls' BEGIN SELECT lab_stop(); END""")
            else:
                # The attempt has committed and the next insert needs a rollback journal.
                def before_insert(sql):
                    if sql.lstrip().startswith("INSERT INTO lab_output"):
                        fill_case()
                db.set_trace_callback(before_insert)
        return original(self, tool_name, cmd, *args, **kwargs)

    AuditedRunner.run = execute
    stack.callback(setattr, AuditedRunner, "run", original)


if __name__ == "__main__":
    mode = os.environ["LAB_MODE"]
    if mode not in ("kill", "full") or Path("/case/case.sqlite").exists():
        raise RuntimeError("Expected a fresh fault trial")
    if b"4.11.1" not in subprocess.check_output(["fls", "-V"]):
        raise RuntimeError("Unexpected Sleuth Kit version")
    sqlite3.enable_callback_tracebacks(True)
    try:
        with ExitStack() as stack:
            install(stack, False)
            inject(stack, mode)
            cli.main()
    except sqlite3.Error as exc:
        if mode == "full" and exc.sqlite_errorcode == sqlite3.SQLITE_FULL:
            print("Verified SQLITE_FULL", file=sys.stderr)
            sys.exit(73)
        raise
