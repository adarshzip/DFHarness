"""Run inside the pinned, offline Linux worker with read-only NIST evidence."""

import ctypes as c
import errno
import os
import signal
import sqlite3
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

from journal import journal, run, states, verify_image

IMAGE = Path("/evidence/dfr-01-xfat.dd")
SCRATCH = Path("/scratch")
PLAN = {
    "image_sha256": "bb3755982959e189d7cfc7a4819553406e5c64e67a11d6b875ea1d4f23fa745b",
    "evidence": IMAGE.name,
    "offset_bytes": 2048 * 512,
    "inodes": ["2", "393", "396"],
    "initiator": "lab",
    "reader": "TSK 4.11.1 tsk_fs_fls(flags=12,walk=3,prefix=NULL,skew=0)",
}


@contextmanager
def reader(path=IMAGE, offset=PLAN["offset_bytes"], *, limit=None):
    # This ABI and stdout redirection are only for this single-threaded test process.
    lib = c.CDLL("libtsk.so.19", use_errno=True)
    libc = c.CDLL(None, use_errno=True)
    ptr = c.c_void_p
    stdout = ptr.in_dll(libc, "stdout")

    def bind(name, result, *args):
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = args, result
        return fn

    open_image = bind("tsk_img_open_utf8_sing", ptr, c.c_char_p, c.c_int, c.c_uint)
    open_fs = bind("tsk_fs_open_img", ptr, ptr, c.c_int64, c.c_int)
    close_image = bind("tsk_img_close", None, ptr)
    close_fs = bind("tsk_fs_close", None, ptr)
    listing = bind("tsk_fs_fls", c.c_uint8, ptr, c.c_int, c.c_uint64, c.c_int, c.c_char_p, c.c_int32)
    reset = bind("tsk_error_reset", None)
    parse = bind("tsk_fs_parse_inum", c.c_int, c.c_char_p, c.POINTER(c.c_uint64), ptr, ptr, ptr, ptr)
    image = open_image(os.fsencode(path), 0, 0)
    if not image:
        raise OSError("Image open failed")
    try:
        fs = open_fs(image, offset, 0)
        if not fs:
            raise OSError("Filesystem open failed")
        try:
            def read(inode):
                reset()
                number = c.c_uint64()
                if parse(inode.encode(), c.byref(number), None, None, None, None):
                    raise ValueError("Invalid TSK directory identifier")
                with tempfile.TemporaryFile() as output:
                    saved = os.dup(1)
                    try:
                        os.dup2(output.fileno(), 1)
                        libc.clearerr(stdout)
                        c.set_errno(0)
                        rc = listing(fs, 12, number, 3, None, 0)
                        if libc.fflush(stdout) or libc.ferror(stdout):
                            if c.get_errno() in (errno.ENOSPC, errno.EDQUOT):
                                raise OSError(c.get_errno(), "Directory output write failed")
                            raise OSError("Directory output write failed")
                    finally:
                        os.dup2(saved, 1)
                        os.close(saved)
                    if limit is not None and os.fstat(output.fileno()).st_size > limit:
                        raise ValueError("Directory listing exceeds lab limit")
                    output.seek(0)
                    return rc, output.read()

            yield read
        finally:
            close_fs(fs)
    finally:
        close_image(image)


def fill_scratch():
    with (SCRATCH / "fill").open("xb", buffering=0) as out:
        try:
            while True:
                out.write(bytes(4096))
        except OSError as exc:
            if exc.errno != errno.ENOSPC:
                raise


def interrupt(path, fault):
    with journal(path, PLAN, resume=False) as db, reader() as read:
        if fault == "kill":
            # Stop after SQLite inserts the second result but before COMMIT.
            # Force dirty pages out of SQLite's cache before killing the writer.
            db.execute("CREATE TABLE spill (data BLOB)")
            db.execute("PRAGMA cache_size=4")
            db.create_function("stop_now", 0, lambda: os.kill(os.getpid(), signal.SIGKILL))
            db.execute("""CREATE TEMP TRIGGER stop AFTER INSERT ON outcome
                          WHEN NEW.attempt_id=2 BEGIN
                              INSERT INTO spill VALUES (zeroblob(131072));
                              SELECT stop_now();
                          END""")

        def inject(inode):
            data = read(inode)
            if inode == "393" and fault == "full":
                fill_scratch()
            return data

        try:
            run(db, IMAGE, inject)
        except sqlite3.Error as exc:
            if fault != "full" or exc.sqlite_errorcode != sqlite3.SQLITE_FULL:
                raise
            return
        raise AssertionError("Fault missed")


def trial(fault, expected):
    path = SCRATCH / (fault + ".sqlite")
    pid = os.fork()
    if pid == 0:
        interrupt(path, fault)
        os._exit(0)
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    assert status == (-signal.SIGKILL if fault == "kill" else 0), status
    if fault == "full":
        (SCRATCH / "fill").unlink()
    else:
        assert path.stat().st_size > 65536
        assert Path(str(path) + "-journal").stat().st_size > 512
    with journal(path, PLAN, resume=True) as db:
        if fault == "kill":
            assert db.execute("SELECT count(*) FROM spill").fetchone() == (0,)
        assert states(db) == ["returned", "unresolved", "pending"], states(db)
        first = db.execute("SELECT * FROM outcome").fetchall()
        with reader() as read:
            assert run(db, IMAGE, read) == ["returned"] * 3
        assert db.execute("SELECT * FROM outcome WHERE attempt_id=1").fetchall() == first
        rows = db.execute("""SELECT inode,status,output FROM attempt JOIN outcome
                             ON attempt.id=outcome.attempt_id ORDER BY id""").fetchall()
        assert rows == [
            ("2", "returned", expected[0]), ("393", "interrupted", None),
            ("393", "returned", expected[1]), ("396", "returned", expected[2]),
        ]
    with journal(path, PLAN, resume=True) as db:
        assert run(db, IMAGE, lambda _: 1 / 0) == ["returned"] * 3
    print(fault, "passed", flush=True)


if __name__ == "__main__":
    if not __debug__ or not os.statvfs(IMAGE).f_flag & os.ST_RDONLY:
        raise RuntimeError("Require assertions and a read-only evidence mount")
    assert os.statvfs(SCRATCH).f_blocks * os.statvfs(SCRATCH).f_frsize <= 2**21
    assert b"4.11.1" in subprocess.check_output(["fls", "-V"])
    verify_image(IMAGE, PLAN)
    expected = [subprocess.check_output(["fls", "-o", "2048", IMAGE, n]) for n in PLAN["inodes"]]
    for fault in ("kill", "full"):
        trial(fault, expected)
