"""Synthetic reader faults. Also used by the offline worker integration test."""

import errno
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from pathlib import Path

from supervisor import HEADER, MAX_BYTES, child, reader


@contextmanager
def fake(path, offset):
    def read(inode):
        mode = path.name
        if mode == "full":
            raise OSError(errno.ENOSPC, "Temporary storage full")
        if mode == "oversize":
            os.write(0, HEADER.pack(1, 0, MAX_BYTES + 1))
        if mode == "stale":
            os.write(0, HEADER.pack(0, 0, 0))
        if mode in ("crash", "stall", "cancel_blocked"):
            os.write(0, HEADER.pack(1, 0, 10) + b"part")
            path.touch()
            if mode == "crash":
                os._exit(42)
            time.sleep(30)
        return 0, inode.encode() * 100000

    path.with_suffix(".pid").write_text(str(os.getpid()))
    yield read


def assert_reaped(path):
    pid = int(path.with_suffix(".pid").read_text())
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return
    raise AssertionError(f"Reader {pid} survived session cleanup")


class ReaderTests(unittest.TestCase):
    def test_reuse_and_cleanup(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "good"
            with reader(path, 0, lambda: None, script=__file__) as read:
                for inode in ("5", "24-128-1"):
                    self.assertEqual(read(inode), (0, inode.encode() * 100000))
            assert_reaped(path)

    def test_failed_responses(self):
        for mode, error in (("crash", RuntimeError), ("stall", TimeoutError),
                            ("cancel_blocked", InterruptedError), ("full", OSError),
                            ("oversize", RuntimeError), ("stale", RuntimeError)):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / mode

                def check():
                    if mode == "cancel_blocked" and path.exists():
                        raise InterruptedError("Stopped")

                with self.assertRaises(error) as caught:
                    with reader(path, 0, check, timeout=1 if mode == "stall" else 5,
                                script=__file__) as read:
                        read("5")
                if mode == "full":
                    self.assertEqual(caught.exception.errno, errno.ENOSPC)
                if mode in ("crash", "stall", "cancel_blocked"):
                    self.assertTrue(path.exists())
                assert_reaped(path)


def parent_death(folder):
    # Run as PID 1 in the disposable Linux worker so we can reap the orphan.
    if os.getpid() != 1:
        raise RuntimeError("Run as the container entry point")
    marker = folder / "stall"
    with subprocess.Popen([sys.executable, "-B", __file__, str(marker)]) as parent:
        try:
            end = time.monotonic() + 5
            while not marker.exists():
                if time.monotonic() > end or parent.poll() is not None:
                    raise AssertionError("Reader did not block")
                time.sleep(0.02)
            pid = int(marker.with_suffix(".pid").read_text())
        finally:
            parent.kill()
    end = time.monotonic() + 3
    while time.monotonic() < end:
        found, status = os.waitpid(pid, os.WNOHANG)
        if found:
            assert os.waitstatus_to_exitcode(status) == -signal.SIGKILL
            return
        time.sleep(0.02)
    raise AssertionError("Blocked reader survived supervisor death")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        with reader(Path(sys.argv[1]), 0, lambda: None, script=__file__) as read:
            read("5")
    else:
        child(fake)
