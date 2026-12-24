"""Resolve split EWF files without modifying or staging the original evidence."""

from __future__ import annotations

import csv
import io
import re
import sqlite3
from contextlib import closing
from pathlib import Path

EXTENSION = re.compile(r"\.e(?:\d{2}|[a-z]{2})$", re.I)
_DOWNLOAD = re.compile(r"-\d{3}$")
_SIGNATURE = b"EVF\t\r\n\xff\x00"


def _number(suffix: str) -> int:
    code = suffix[2:].upper()
    if code.isdigit():
        return int(code)
    return 100 + (ord(code[0]) - 65) * 26 + ord(code[1]) - 65


def _header(path: Path) -> tuple[int, bytes] | None:
    with path.open("rb") as stream:
        header = stream.read(13)
        if not header.startswith(_SIGNATURE):
            return None
        if path.stat().st_size < 89:
            raise ValueError(f"Truncated EWF segment: {path.name}")
        stream.seek(-76, 2)
        end = stream.read(16).rstrip(b"\x00")
        return int.from_bytes(header[9:11], "little"), end


def discover(first: Path) -> list[Path]:
    """Use exact stems first. Allow download suffixes only for numbered EWF sets."""
    if not EXTENSION.fullmatch(first.suffix):
        return [first]
    if first.suffix.lower() != ".e01":
        raise ValueError("Select the first segment (.E01) of the image.")
    header = _header(first)
    stem = first.stem.casefold()
    candidates = [
        p
        for p in first.parent.iterdir()
        if EXTENSION.fullmatch(p.suffix)
        and p.is_file()
        and _DOWNLOAD.sub("", p.stem.casefold()) == _DOWNLOAD.sub("", stem)
        and (_number(p.suffix) < 100 or (not p.is_symlink() and _header(p)))
    ]
    files = [p for p in candidates if p.stem.casefold() == stem]
    if header == (1, b"next") and not any(_number(p.suffix) == 2 for p in files):
        base = _DOWNLOAD.sub("", stem)
        files = [p for p in candidates if _DOWNLOAD.sub("", p.stem.casefold()) == base]
    files.sort(key=lambda p: _number(p.suffix))
    if header is None:
        # Leave other formats with EWF-like names to the worker. Never guess aliases.
        return files
    for i, path in enumerate(files, 1):
        if path.is_symlink() or _number(path.suffix) != i:
            raise ValueError(
                f"Missing, duplicate or linked EWF segment at position {i}: {path.name}"
            )
        info = _header(path)
        if not info or info[0] != i:
            raise ValueError(
                f"EWF segment header does not match position {i}: {path.name}"
            )
        if i == len(files) and info[1] == b"next":
            raise ValueError(f"Missing EWF segment {i + 1} after {path.name}")
        if info[1] != (b"done" if i == len(files) else b"next"):
            raise ValueError(f"Unexpected EWF end marker: {path.name}")
    return files


def manifest(first: Path) -> list[dict]:
    files = discover(first)
    if len(files) == 1:
        return []
    segments = []
    for path in files:
        if path.is_symlink():
            raise ValueError(f"Linked EWF segment: {path.name}")
        stat = path.stat()
        suffix = path.suffix.upper() if first.suffix == ".E01" else path.suffix.lower()
        segments.append(
            dict(
                name=path.name,
                mounted=first.stem + suffix,
                size=stat.st_size,
                mtime_ns=str(stat.st_mtime_ns),
            )
        )
    if segments[0]["name"] != first.name:
        raise ValueError("Ambiguous first EWF segment")
    return segments


def file_mount(path: Path, mounted: str) -> list[str]:
    # Docker --mount uses CSV quoting and fails if the source disappears.
    out = io.StringIO()
    csv.writer(out).writerow(
        ["type=bind", f"src={path}", f"dst=/evidence/{mounted}", "readonly"]
    )
    return ["--mount", out.getvalue().rstrip("\r\n")]


def mount_args(first: Path, segments: list[dict]) -> list[str]:
    if not segments:
        return file_mount(first, first.name)
    args = []
    for index, entry in enumerate(segments, 1):
        name, mounted = entry["name"], entry["mounted"]
        path = first.parent / name
        if (
            Path(name).name != name
            or Path(mounted).name != mounted
            or not EXTENSION.fullmatch(path.suffix)
            or _number(path.suffix) != index
            or mounted != first.stem + Path(mounted).suffix
            or Path(mounted).suffix.lower() != path.suffix.lower()
            or (index == 1 and path != first)
        ):
            raise ValueError("Invalid EWF segment mapping")
        if path.is_symlink() or not path.is_file():
            raise FileNotFoundError(f"Missing or linked EWF segment: {name}")
        stat = path.stat()
        if stat.st_size != entry["size"] or str(stat.st_mtime_ns) != entry["mtime_ns"]:
            raise ValueError(f"EWF segment changed since intake: {name}")
        args.extend(file_mount(path, mounted))
    return args


def save_manifest(folder: Path, eid: str, segments: list[dict]) -> None:
    with closing(sqlite3.connect(folder / "case.sqlite")) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS evidence_segments (
            evidence_id TEXT, position INTEGER, name TEXT, mounted TEXT, size INTEGER,
            mtime_ns TEXT, PRIMARY KEY(evidence_id,position))""")
        db.executemany(
            "INSERT INTO evidence_segments VALUES (?,?,?,?,?,?)",
            [
                (eid, i, s["name"], s["mounted"], s["size"], s["mtime_ns"])
                for i, s in enumerate(segments, 1)
            ],
        )


def load_manifest(db: sqlite3.Connection, eid: str) -> list[dict]:
    if not db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='evidence_segments'"
    ).fetchone():
        return []
    return [
        dict(name=n, mounted=m, size=s, mtime_ns=t)
        for n, m, s, t in db.execute(
            """SELECT name,mounted,size,mtime_ns FROM evidence_segments
           WHERE evidence_id=? ORDER BY position""",
            (eid,),
        )
    ]
