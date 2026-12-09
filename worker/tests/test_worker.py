"""Unit tests for dfworker database, audit, and parser modules."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

from dfworker.audit import AuditedRunner, sha256_bytes, sha256_file
from dfworker.db import (
    ingest_csv_to_duckdb,
    init_case_db,
    list_duckdb_tables,
    query_duckdb_readonly,
)
from dfworker.intake import bodyfile_to_csv, parse_browser_history_db
from dfworker.tools import detect_fs_type, parse_fls_lines, parse_mmls_output


def test_init_case_db_creates_tables(tmp_path: Path) -> None:
    sqlite_path = tmp_path / "case.sqlite"
    conn = init_case_db(sqlite_path)
    tables = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    conn.close()
    assert {
        "cases",
        "partitions",
        "audit_log",
        "extracted_files",
        "findings",
        "messages",
    }.issubset(tables)


def test_audited_runner_logs_execution_and_hashes(tmp_path: Path) -> None:
    sqlite_path = tmp_path / "case.sqlite"
    conn = init_case_db(sqlite_path)
    conn.execute(
        "INSERT INTO cases VALUES ('c1', 'test', '/img', 'abc', 10, '2026-01-01T00:00:00Z', 'ingesting')"
    )
    conn.commit()

    runner = AuditedRunner(conn, case_id="c1", initiator="intake")
    res = runner.run(
        "echo_tool",
        [sys.executable, "-c", "import sys; sys.stdout.write('forensic-ok')"],
    )
    assert res.exit_code == 0
    assert res.output_sha256 == sha256_bytes(b"forensic-ok")

    row = conn.execute("SELECT * FROM audit_log WHERE id = ?", (res.audit_id,)).fetchone()
    conn.close()
    assert row["tool_name"] == "echo_tool"
    assert row["initiator"] == "intake"
    assert row["output_sha256"] == res.output_sha256
    assert json.loads(row["args_json"])[0] == sys.executable


def test_audited_runner_stdout_to_file(tmp_path: Path) -> None:
    sqlite_path = tmp_path / "case.sqlite"
    conn = init_case_db(sqlite_path)
    conn.execute(
        "INSERT INTO cases VALUES ('c2', 'test', '/img', 'abc', 10, '2026-01-01T00:00:00Z', 'ingesting')"
    )
    conn.commit()

    out_file = tmp_path / "extracted.bin"
    runner = AuditedRunner(conn, case_id="c2", initiator="intake")
    res = runner.run(
        "extract",
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\x00\\x01\\x02\\x03')"],
        stdout_to_file=out_file,
    )
    conn.close()
    assert out_file.read_bytes() == b"\x00\x01\x02\x03"
    assert res.output_sha256 == sha256_file(out_file)


def test_parse_mmls_output_skips_meta_and_unallocated() -> None:
    sample = """DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000002047   0000002048   Unallocated
002:  000:000   0000002048   0000206847   0000204800   NTFS / exFAT (0x07)
003:  000:001   0000206848   0000411647   0000204800   Win95 FAT32 (0x0b)
"""
    sector_size, parts = parse_mmls_output(sample)
    assert sector_size == 512
    assert len(parts) == 2
    assert parts[0]["slot"] == "000:000"
    assert parts[0]["start_sector"] == 2048
    assert parts[0]["byte_offset"] == 2048 * 512
    assert parts[1]["slot"] == "000:001"


def test_detect_fs_type_and_fls_parser() -> None:
    fsstat_sample = """FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: NTFS
Volume Serial Number: 1234567890ABCDEF
Sector Size: 512
"""
    fs_type, sector_size = detect_fs_type(fsstat_sample)
    assert fs_type == "NTFS"
    assert sector_size == 512

    fls_sample = """r/r 4-128-4:\t$AttrDef
d/d 5:\tUsers
r/r * 123-128-1:\tdeleted.exe
"""
    entries = parse_fls_lines(fls_sample)
    assert len(entries) == 3
    assert entries[0].name == "$AttrDef"
    assert not entries[0].is_dir
    assert entries[1].is_dir
    assert entries[2].deleted
    assert entries[2].inode == "123-128-1"


def test_duckdb_csv_ingest_and_readonly_query(tmp_path: Path) -> None:
    csv_path = tmp_path / "mft.csv"
    csv_path.write_text(
        "EntryNumber,FileName,FileSize\n"
        "5,Users,0\n"
        "42,cmd.exe,289792\n",
        encoding="utf-8",
    )
    duckdb_path = tmp_path / "artifacts.duckdb"
    loaded = ingest_csv_to_duckdb(duckdb_path, "mft_entries", [csv_path])
    assert loaded == 2
    assert list_duckdb_tables(duckdb_path) == {"mft_entries": 2}

    res = query_duckdb_readonly(
        duckdb_path, "SELECT FileName, FileSize FROM mft_entries ORDER BY EntryNumber", limit=1
    )
    assert res["columns"] == ["FileName", "FileSize"]
    assert res["rows"] == [["Users", 0]]
    assert res["truncated"] is True

    with pytest.raises(ValueError):
        query_duckdb_readonly(duckdb_path, "DROP TABLE mft_entries")

    with pytest.raises(ValueError):
        query_duckdb_readonly(duckdb_path, "SELECT 1; SELECT 2")


def test_bodyfile_to_csv(tmp_path: Path) -> None:
    bf = tmp_path / "bodyfile.txt"
    bf.write_text(
        "0|/Windows/notepad.exe|100-128-1|r/rrwxrwxrwx|0|0|201216|1700000000|1700000000|1700000000|1700000000\n",
        encoding="utf-8",
    )
    out_csv = tmp_path / "fs.csv"
    count = bodyfile_to_csv(bf, out_csv, partition_id=1)
    assert count == 1
    content = out_csv.read_text(encoding="utf-8")
    assert "/Windows/notepad.exe" in content
    assert "2023-11-14T22:13:20Z" in content


def test_filesystem_entries_preserves_ntfs_string_inodes_after_fat32(tmp_path: Path) -> None:
    fat_csv = tmp_path / "fat.csv"
    fat_csv.write_text("partition_id,name,inode\n1,/EFI,5\n", encoding="utf-8")
    ntfs_csv = tmp_path / "ntfs.csv"
    ntfs_csv.write_text(
        "partition_id,name,inode\n3,/Program Files (x68)/test.jpg,116440-128-1\n",
        encoding="utf-8",
    )
    duckdb_path = tmp_path / "artifacts.duckdb"
    assert (
        ingest_csv_to_duckdb(
            duckdb_path,
            "filesystem_entries",
            [fat_csv],
            append=True,
            types_override={"inode": "VARCHAR"},
        )
        == 1
    )
    assert (
        ingest_csv_to_duckdb(
            duckdb_path,
            "filesystem_entries",
            [ntfs_csv],
            append=True,
            types_override={"inode": "VARCHAR"},
        )
        == 1
    )
    res = query_duckdb_readonly(
        duckdb_path, "SELECT partition_id, name, inode FROM filesystem_entries ORDER BY partition_id"
    )
    assert res["rows"] == [
        [1, "/EFI", "5"],
        [3, "/Program Files (x68)/test.jpg", "116440-128-1"],
    ]


def test_parse_browser_history_db_chromium(tmp_path: Path) -> None:
    db_path = tmp_path / "History"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER)"
    )
    conn.execute(
        "CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT, referrer TEXT, total_bytes INTEGER, received_bytes INTEGER, start_time INTEGER, end_time INTEGER)"
    )
    # 2023-08-18T03:00:00Z in WebKit microseconds: 13336801200000000
    webkit_ts = 13336801200000000
    conn.execute(
        "INSERT INTO urls VALUES (1, 'https://example.com/upload', 'Upload Page', 3, 1, ?)",
        (webkit_ts,),
    )
    conn.execute(
        "INSERT INTO downloads VALUES (1, 'C:\\Users\\craig\\Downloads\\file.zip', 'https://example.com/dl', '', 4096, 4096, ?, ?)",
        (webkit_ts, webkit_ts),
    )
    conn.commit()
    conn.close()

    h_rows, d_rows = parse_browser_history_db(db_path, "Chrome", "craig")
    assert len(h_rows) == 1
    assert h_rows[0][0:4] == ["Chrome", "craig", "https://example.com/upload", "Upload Page"]
    assert h_rows[0][6].startswith("2023-08-18T")
    assert len(d_rows) == 1
    assert d_rows[0][2] == "C:\\Users\\craig\\Downloads\\file.zip"
    assert d_rows[0][5] == 4096
