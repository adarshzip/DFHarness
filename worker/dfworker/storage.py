"""Leave room for case status updates while intake writes derived files."""

import errno
import shutil
import sqlite3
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
