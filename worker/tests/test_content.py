import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from dfworker import content
from dfworker.audit import AuditedRunner
from dfworker.db import init_case_db


@pytest.mark.parametrize("chunk", [1, 11, 64, 127])
@pytest.mark.parametrize("codec", ["utf-8", "utf-16le", "utf-16be"])
def test_all_offsets_and_context(monkeypatch, chunk, codec):
    monkeypatch.setattr(content, "CHUNK", chunk)
    needle = "é狐".encode(codec)
    data = needle + b"*" * 55 + needle * 4 + b"!" * 60 + needle + b"*"
    for start, end in [(0, len(data)), (1, len(data) - 2), (57, 70)]:
        report = dict(start=start, end=end, hits=[])
        content.scan(report, {codec: needle}, lambda a, b: data[a:b])
        assert report["complete"] and report["searched_end"] == end
        expected = [i for i in range(start, end) if data.startswith(needle, i, end)]
        assert [h["offset"] for h in report["hits"]] == expected
        for hit in report["hits"]:
            i = hit["offset"]
            assert hit["before_hex"] == data[max(start, i - 24) : i].hex()
            assert (
                hit["after_hex"]
                == data[i + len(needle) : min(end, i + len(needle) + 24)].hex()
            )


def test_page_and_failure(monkeypatch):
    monkeypatch.setattr(content, "CHUNK", 64)
    data = b"a" * 100
    for start, count in [(0, 32), (32, 32), (64, 32), (96, 2)]:
        r = dict(start=start, end=100, hits=[])
        content.scan(r, {"utf-8": b"aaa"}, lambda a, b: data[a:b])
        assert [h["offset"] for h in r["hits"]] == list(range(start, start + count))
        if start < 96:
            assert (
                r["truncated"]
                and r["next_offset"] == r["searched_end"] == start + count
            )
        else:
            assert r["complete"]
    r = dict(start=0, end=100, hits=[])
    with pytest.raises(OSError):
        content.scan(r, {"utf-8": b"ab"}, lambda a, b: data[a : min(b, 80)])
    assert r["searched_end"] == 39


@pytest.mark.parametrize("fail", ["", "short", "changed"])
def test_disk_snapshot(monkeypatch, tmp_path, fail):
    db = init_case_db(tmp_path / "case.sqlite")
    db.execute("INSERT INTO cases VALUES ('id','name','now','ready')")
    db.execute("""INSERT INTO evidence(evidence_id,case_id,label,host_path,format,image_path,
        image_sha256,image_size_bytes,created_at_utc,status)
        VALUES('E002','id','test','/test','DD','/evidence/test','hash',2048,'now','ready')""")
    db.commit()
    runner = AuditedRunner(db, "id", "agent", "E002")
    path = Path("/evidence/test")
    monkeypatch.setattr(Path, "is_file", lambda self: self == path)
    monkeypatch.setattr(
        content.os, "statvfs", lambda _: SimpleNamespace(f_flag=content.os.ST_RDONLY)
    )
    stamps = iter([1, 2 if fail == "changed" else 1])
    monkeypatch.setattr(content, "source_state", lambda _: next(stamps))
    data = b"ABC" + b"*" * 505 + b"ABC" + b"*" * 1537

    def execute(tool, cmd):
        if tool == "img_stat":
            return SimpleNamespace(
                audit_id=4, stdout=b"Size of data in bytes: 2048", exit_code=0
            )
        assert cmd[1:-1] == ["-b", "512", "-e", "1"]
        return SimpleNamespace(
            audit_id=5, stdout=data[: 1023 if fail == "short" else 1024], exit_code=0
        )

    runner.run = execute
    request = dict(
        evidence_id="E002", start=1, length=510, term="ABC", encoding="utf-8"
    )
    r = content.search(runner, path, request)
    row = db.execute(
        """SELECT * FROM audit_log JOIN audit_results ON id=audit_id"""
    ).fetchone()
    assert row["exit_code"] == int(bool(fail)) and row["evidence_id"] == "E002"
    assert hashlib.sha256(row["payload"].encode()).hexdigest() == row["output_sha256"]
    assert r.pop("audit_id") == row["id"] and r == json.loads(row["payload"])
    assert r["complete"] == (not fail)
    if fail:
        assert r["searched_end"] == 1 and r["error"] and not r["hits"]
    else:
        assert [h["offset"] for h in r["hits"]] == [508]
        assert not r["hits"][0]["after_hex"]
    db.close()


@pytest.mark.parametrize("chunk", [1, 19, 128])
def test_mixed_encoding_pages(monkeypatch, chunk):
    monkeypatch.setattr(content, "CHUNK", chunk)
    patterns = {codec: "A".encode(codec) for codec in content.ENCODINGS}
    data = b"A" * 31 + b"A\0" * 19 + b"\0A" * 7
    expected = sorted(
        (i, codec)
        for codec, needle in patterns.items()
        for i in range(len(data))
        if data.startswith(needle, i)
    )
    actual = []
    start = 0
    while start < len(data):
        report = dict(start=start, end=len(data), hits=[])
        content.scan(report, patterns, lambda a, b: data[a:b])
        assert 0 < len(report["hits"]) <= 32
        assert report["searched_end"] > start
        actual.extend((hit["offset"], hit["encoding"]) for hit in report["hits"])
        start = report["searched_end"]
    assert actual == expected


def test_context_retains_decisive_bytes(monkeypatch):
    monkeypatch.setattr(content, "CHUNK", 7)
    patterns = {codec: "ref".encode(codec) for codec in content.ENCODINGS}
    data = b"\xff" + "before ref 34".encode("utf-16le") + b"\0" * 24 + b"ref 16\n"
    report = dict(start=0, end=len(data), hits=[])
    calls = []

    def read(a, b):
        calls.append((a, b))
        return data[a:b]

    content.scan(report, patterns, read)
    assert sum(b - a for a, b in calls) == len(data)
    hit = next(h for h in report["hits"] if h["encoding"] == "utf-16le")
    assert hit["before_text"] == "before " and hit["after_text"] == " 34"
    assert hit["before_hex"].startswith("ff")
    assert report["hits"][-1]["after_text"] == " 16\n"
