"""Leave room for case status updates while intake writes derived files."""

import errno
import os
import shutil
import sqlite3
from contextlib import suppress
from pathlib import Path

import duckdb

MIN_FREE = 256 << 20
FULL_MESSAGE = (
    "Intake stopped for insufficient storage. Free space on the case or worker "
    "volume, then reopen the case to check coverage."
)


def check_space(folder: Path) -> None:
    free = shutil.disk_usage(folder).free
    if free < MIN_FREE:
        raise OSError(
            errno.ENOSPC,
            f"{FULL_MESSAGE} {free >> 20} MiB available, {MIN_FREE >> 20} MiB minimum.",
        )


def full_message(text: str) -> bool:
    return any(
        term in text.lower()
        for term in (
            "no space left on device",
            "disk quota exceeded",
            "database or disk is full",
        )
    )


def storage_failure(exc: Exception) -> bool:
    if isinstance(exc, OSError):
        return exc.errno in (errno.ENOSPC, errno.EDQUOT)
    if isinstance(exc, sqlite3.Error):
        return getattr(
            exc, "sqlite_errorcode", None
        ) == sqlite3.SQLITE_FULL or full_message(str(exc))
    return isinstance(exc, duckdb.IOException) and full_message(str(exc))


class StorageSignal:
    """Reserve space before intake. Keep the original descriptor until commit."""

    def __init__(self, folder: Path, job: str, evidence_id: str):
        self.path = folder / f".storage-{job}"
        self.payload = f"storage-full-v1 {job} {evidence_id}\n".encode()

    def __enter__(self):
        self.finished = False
        self.stream = self.path.open("xb", buffering=0)
        try:
            if self.stream.write(bytes(len(self.payload))) != len(self.payload):
                raise OSError(errno.ENOSPC, FULL_MESSAGE)
            os.fsync(self.stream.fileno())
        except BaseException:
            self.committed()
            self.stream.close()
            raise
        return self

    def record(self):
        # A torn or missing signal must never become a confirmed diagnosis.
        if self.finished:
            return
        with suppress(OSError):
            if os.pwrite(self.stream.fileno(), self.payload, 0) == len(self.payload):
                os.fsync(self.stream.fileno())
                self.finished = True

    def committed(self):
        self.finished = True
        with suppress(OSError):
            if os.path.samefile(self.stream.fileno(), self.path):
                self.path.unlink()

    def __exit__(self, kind, exc, tb):
        try:
            if exc is not None and storage_failure(exc):
                self.record()
        finally:
            self.stream.close()
