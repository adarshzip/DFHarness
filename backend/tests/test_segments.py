import sqlite3

import pytest

from app import segments
from app.config import inspect_image_path


def make(path, n, marker=b"done"):
    path.write_bytes(
        b"EVF\t\r\n\xff\x00\x01"
        + n.to_bytes(2, "little")
        + b"\0\0"
        + marker.ljust(76, b"\0")
    )
    return path


def test_download_suffixes_roundtrip(tmp_path):
    first = make(tmp_path / "USB-011.E01", 1, b"next")
    second = make(tmp_path / "USB-003.E02", 2)
    details = inspect_image_path(str(first))
    assert details["remapped"] and details["segments"] == [first.name, second.name]
    mapping = segments.manifest(first)
    segments.save_manifest(tmp_path, "E001", mapping)
    with sqlite3.connect(tmp_path / "case.sqlite") as db:
        assert segments.load_manifest(db, "E001") == mapping
    args = segments.mount_args(first, mapping)
    assert args[-1].endswith("USB-003.E02,dst=/evidence/USB-011.E02,readonly")
    second.write_bytes(b"changed")
    with pytest.raises(ValueError, match="changed"):
        segments.mount_args(first, mapping)


def test_incomplete_or_ambiguous(tmp_path):
    first = make(tmp_path / "USB-011.E01", 1, b"next")
    with pytest.raises(ValueError, match="Missing"):
        segments.manifest(first)
    make(tmp_path / "USB-003.E02", 3)
    with pytest.raises(ValueError, match="header"):
        segments.manifest(first)
    make(tmp_path / "USB-003.E02", 2)
    make(tmp_path / "USB-002.E02", 2)
    with pytest.raises(ValueError):
        segments.manifest(first)
