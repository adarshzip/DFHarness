"""Unit tests for dfworker database, audit, and parser modules."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

from dfworker.audit import AuditedRunner, hash_file_all, sha256_bytes, sha256_file
from dfworker.db import (
    ingest_csv_to_duckdb,
    init_case_db,
    list_duckdb_tables,
    query_duckdb_readonly,
)
from dfworker.intake import bodyfile_to_csv, parse_browser_history_db
from dfworker.tools import (
    detect_fs_type,
    detect_magic_mime,
    inspect_archive_file,
    is_extension_mismatch,
    parse_fls_lines,
    parse_mmls_output,
)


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
        "INSERT INTO cases VALUES ('c1', 'test', '2026-01-01T00:00:00Z', 'ingesting')"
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
        "INSERT INTO cases VALUES ('c2', 'test', '2026-01-01T00:00:00Z', 'ingesting')"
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


def test_multihash_magic_bytes_and_archive_inspection(tmp_path: Path) -> None:
    import hashlib
    import subprocess
    import zipfile

    case_dir = tmp_path / "case"
    extracted_dir = case_dir / "extracted" / "p3" / "adhoc"
    extracted_dir.mkdir(parents=True)

    jpeg_bytes = b"\xff\xd8\xff\xe0" + b"FAKEJPEGDATA" * 4
    webp_bytes = b"RIFF\x24\x00\x00\x00WEBPVP8 " + b"\x00" * 16
    avif_bytes = b"\x00\x00\x00\x1cftypavif" + b"\x00" * 16

    sample_file = tmp_path / "sample.jpg"
    sample_file.write_bytes(jpeg_bytes)
    hashes = hash_file_all(sample_file)
    assert hashes["md5"] == hashlib.md5(jpeg_bytes).hexdigest()
    assert hashes["sha1"] == hashlib.sha1(jpeg_bytes).hexdigest()
    assert hashes["sha256"] == hashlib.sha256(jpeg_bytes).hexdigest()

    assert detect_magic_mime(jpeg_bytes) == "image/jpeg"
    assert detect_magic_mime(webp_bytes) == "image/webp"
    assert detect_magic_mime(avif_bytes) == "image/avif"
    assert is_extension_mismatch("tax_return.xlsx", "image/jpeg") is True
    assert is_extension_mismatch("7-zip.exe", "image/webp") is True
    assert is_extension_mismatch("photo.jpg", "image/jpeg") is False

    # Build both a .zip and a .7z archive containing duplicate spoofed JPEGs
    src_dir = tmp_path / "src_files"
    src_dir.mkdir()
    (src_dir / "fake_statement.pdf").write_bytes(jpeg_bytes)
    (src_dir / "real_copy.jpg").write_bytes(jpeg_bytes)

    zip_path = extracted_dir / "bundle.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.write(src_dir / "fake_statement.pdf", arcname="fake_statement.pdf")
        zf.write(src_dir / "real_copy.jpg", arcname="real_copy.jpg")

    seven_z_path = extracted_dir / "Windows Defector.7z"
    subprocess.run(
        ["7z", "a", str(seven_z_path), str(src_dir / "fake_statement.pdf"), str(src_dir / "real_copy.jpg")],
        check=True,
        capture_output=True,
    )

    conn = init_case_db(case_dir / "case.sqlite")
    conn.execute(
        "INSERT INTO cases VALUES ('c3', 'case3', '2026-01-01T00:00:00Z', 'ready')"
    )
    conn.execute("""INSERT INTO evidence
        (evidence_id,case_id,label,host_path,format,image_path,image_sha256,image_size_bytes,created_at_utc,status)
        VALUES ('E001','c3','Disk','/tmp/img','raw','/img','abc',100,'now','ready')""")
    part_cur = conn.execute(
        "INSERT INTO partitions (case_id, evidence_id, slot, start_sector, byte_offset, length_sectors, fs_type, description) "
        "VALUES ('c3', 'E001', '000:000', 2048, 1048576, 204800, 'NTFS', 'Basic data')"
    )
    part_id = int(part_cur.lastrowid)
    conn.execute(
        "INSERT INTO audit_log (case_id, timestamp_utc, initiator, tool_name, command_line, args_json, exit_code, output_sha256, output_path, duration_ms) "
        "VALUES ('c3', '2026-01-01T00:00:01Z', 'agent', 'extract', 'icat', '[]', 0, 'aaa', NULL, 10)"
    )
    cur = conn.execute(
        "INSERT INTO extracted_files (case_id, partition_id, inode, original_path, local_path, sha256, size_bytes, file_type, audit_id) "
        "VALUES ('c3', ?, '116514', '/Program Files (x68)/Windows Defector.7z', ?, ?, ?, '7-zip archive', 1)",
        (part_id, str(seven_z_path), sha256_file(seven_z_path), seven_z_path.stat().st_size),
    )
    archive_id = int(cur.lastrowid)
    conn.commit()

    runner = AuditedRunner(conn, case_id="c3", initiator="agent")
    res = inspect_archive_file(
        runner=runner,
        conn=conn,
        case_dir=case_dir,
        case_id="c3",
        extracted_file_id=archive_id,
        extract_members=["fake_statement.pdf"],
    )
    assert res["ok"] is True
    assert res["total_members"] == 2
    assert res["unique_md5_count"] == 1
    assert res["unique_sha1_count"] == 1
    assert res["unique_sha256_count"] == 1
    assert res["extension_mismatch_count"] == 1
    assert res["extension_mismatches"][0]["member_path"] == "fake_statement.pdf"
    assert res["extension_mismatches"][0]["detected_mime"] == "image/jpeg"
    assert res["duplicate_group_count"] == 1
    assert len(res["extracted_members"]) == 1
    extracted_id = res["extracted_members"][0]["extracted_file_id"]
    ext_row = conn.execute("SELECT * FROM extracted_files WHERE id = ?", (extracted_id,)).fetchone()
    assert ext_row is not None
    assert Path(ext_row["local_path"]).is_file()
    conn.close()


def test_multi_image_storage_intake(tmp_path, monkeypatch):
    from dfworker import intake
    from dfworker.tools import PartitionInfo

    def discover(runner, image, **kwargs):
        assert runner.evidence_id
        fs = {"a": "exFAT", "b": "NTFS", "c": "UNKNOWN"}[image.parent.name]
        return [PartitionInfo("0", 0, 0, 4096, fs, "raw")]

    def listing(runner, image, start, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"0|/{image.parent.name}.txt|3|r/rrwx|0|0|1|0|0|0|0\n")
        from types import SimpleNamespace
        aid = runner.record_custom("fls", "fixture", {}, 0, path.read_bytes(), 0)
        return SimpleNamespace(exit_code=0, audit_id=aid)

    monkeypatch.setattr(intake, "discover_partitions", discover)
    monkeypatch.setattr(intake, "list_bodyfile", listing)
    monkeypatch.setattr(intake, "_resolve_dir_inode", lambda *args: (None, []))
    monkeypatch.setattr(intake, "_process_ntfs_partition", lambda *args: pytest.fail("Not Windows"))
    case = tmp_path / "test"
    for index, name in enumerate("abc", 1):
        image = tmp_path / name / "disk.img"
        image.parent.mkdir()
        image.write_text(name)
        result = intake.run_intake(image, case, "test", add=index > 1)
        assert result["evidence_id"] == f"E00{index}"
        assert result["image_sha256"] == sha256_file(image)
        assert result["partitions"][0]["id"] == index
        assert result["status"] == ("partial" if name == "c" else "ready")
        assert result["partitions"][0]["profile"] == ("unsupported" if name == "c" else "storage")
    with sqlite3.connect(case / "case.sqlite") as db:
        rows = db.execute("""SELECT i.evidence_id, p.evidence_id, p.tool_name
            FROM audit_log i JOIN audit_log p ON json_extract(i.args_json, '$.parser_audit_id')=p.id
            WHERE i.tool_name='index_csv' ORDER BY i.id""").fetchall()
        assert rows == [("E001", "E001", "fls"), ("E002", "E002", "fls")]
    with pytest.raises(ValueError, match="already registered"):
        intake.run_intake(image, case, "test", add=True)
    with pytest.raises(ValueError, match="Add evidence"):
        intake.run_intake(image, case, "test")
    assert query_duckdb_readonly(case / "artifacts.duckdb",
        "SELECT evidence_id, partition_id, name, inode FROM filesystem_entries ORDER BY 1"
    )["rows"] == [["E001", 1, "/a.txt", "3"], ["E002", 2, "/b.txt", "3"]]


def test_windows_profile_requires_live_hives(monkeypatch):
    from dfworker import intake
    from dfworker.tools import FlsEntry, PartitionInfo

    entries = [FlsEntry("r/r", False, "10", "SYSTEM"), FlsEntry("r/r", True, "11", "Software")]
    monkeypatch.setattr(intake, "_resolve_dir_inode", lambda *args: ("5", entries))
    part = PartitionInfo("0", 0, 0, 100, "NTFS", "Data")
    assert intake._profile(None, None, part)[0] == "storage"
    entries.append(FlsEntry("r/r", False, "12", "software"))
    assert intake._profile(None, None, part)[0] == "windows"


def test_quick_probe_and_partition_provenance(tmp_path):
    assert detect_fs_type("exfat\n")[0] == "exFAT"
    assert detect_fs_type("fat32\n")[0] == "FAT32"
    db = tmp_path / "artifacts.duckdb"
    csv = tmp_path / "prefetch.csv"
    csv.write_text("ExecutableName,RunCount\nA.EXE,3\n")
    for i in (1, 2):
        ingest_csv_to_duckdb(db, "prefetch_entries", [csv], append=True,
                             evidence_id=f"E00{i}", partition_id=i)
    assert query_duckdb_readonly(db,
        "SELECT evidence_id,partition_id FROM prefetch_entries ORDER BY 1"
    )["rows"] == [["E001", 1], ["E002", 2]]


def test_directory_scan_short_read_revokes_only_current_hash(tmp_path, monkeypatch):
    import io
    from types import SimpleNamespace
    import duckdb
    from dfworker.tools import hash_and_identify_directory

    with duckdb.connect(str(tmp_path / "artifacts.duckdb")) as d:
        d.execute("""CREATE TABLE filesystem_entries AS SELECT 1 partition_id,'27' inode,
                 '/file' AS name,4 size_bytes,'r/r' AS mode""")
    db = init_case_db(tmp_path / "case.sqlite")
    db.execute("PRAGMA foreign_keys=OFF")
    runner = AuditedRunner(db, "test", evidence_id="E001")
    monkeypatch.setattr(
        "dfworker.tools.detect_mime_from_header", lambda data: "text/plain"
    )

    def scan(data, code):
        proc = SimpleNamespace(
            stdout=io.BytesIO(data), communicate=lambda: (None, b""), returncode=code
        )
        monkeypatch.setattr("dfworker.tools.subprocess.Popen", lambda *a, **kw: proc)
        return hash_and_identify_directory(
            runner, tmp_path, tmp_path / "test.img", 1, 0, "/"
        )

    for bad, code in [(b"x", 0), (b"extra", 0), (b"test", 1)]:
        first = scan(b"test", 0)
        assert db.execute("SELECT sha256 FROM file_signatures").fetchone()[
            0
        ] == sha256_bytes(b"test")
        failed = scan(bad, code)
        assert failed["errors"] and not failed["files"]
        assert not db.execute("SELECT * FROM file_signatures").fetchall()
        assert (
            db.execute(
                "SELECT exit_code FROM audit_log WHERE id=?", (failed["audit_id"],)
            ).fetchone()[0]
            == 1
        )
        saved = db.execute(
            "SELECT payload FROM audit_results WHERE audit_id=?", (first["audit_id"],)
        ).fetchone()[0]
        assert json.loads(saved)["files"][0]["sha256"] == sha256_bytes(b"test")
    db.close()


def test_csv_strict_import_and_schema_changes(tmp_path):
    import duckdb

    db = tmp_path / "index.duckdb"
    src = tmp_path / "example.csv"
    src.write_text("Name,Value\n" + "x,1\n" * 22000 + '"a,b",late\n"two\nlines",2\n')
    assert ingest_csv_to_duckdb(db, "items", [src]) == 22002
    src.write_text('Name,Value,Extra\n"one, more",3,true\n')
    assert ingest_csv_to_duckdb(db, "items", [src], append=True) == 1
    src.write_text("Name,Value\nx,3\nx,4,unexpected\n")
    import csv

    with pytest.raises(csv.Error):
        ingest_csv_to_duckdb(db, "items", [src], append=True)
    with duckdb.connect(str(db), read_only=True) as con:
        assert con.execute("SELECT count(*), count(Extra) FROM items").fetchone() == (
            22003,
            1,
        )
        assert con.execute("SELECT Name FROM items WHERE Value='late'").fetchone() == (
            "a,b",
        )


def test_intake_stop_before_hash(tmp_path, monkeypatch):
    from dfworker import intake
    import uuid

    job = str(uuid.uuid4())
    monkeypatch.setenv("DFHARNESS_INTAKE_JOB", job)
    src = tmp_path / "sample.img"
    src.write_bytes(b"a")
    (tmp_path / f".stop-{job}").touch()
    with pytest.raises(InterruptedError):
        intake.run_intake(src, tmp_path, "test")
    with sqlite3.connect(tmp_path / "case.sqlite") as db:
        assert db.execute("SELECT status FROM cases").fetchone() == ("partial",)
        assert db.execute(
            "SELECT job_id,status FROM intake_jobs JOIN evidence USING(evidence_id)"
        ).fetchone() == (job, "failed")


def test_setupapi_keeps_install_spans_separate(tmp_path):
    import csv
    from dfworker.intake import setupapi_usb_sections

    source = tmp_path / "setupapi.dev.log"
    output = tmp_path / "sections.csv"
    source.write_text(
        ">>> [USB incomplete]\n>>> Section start t0\n"
        ">>> [Other]\n>>> Section start t1\n<<< Section end t2\n"
        ">>>  [USBSTOR, sample]\n>>>  Section start t3\n<<<  Section end t4\n",
        encoding="utf-16",
    )
    setupapi_usb_sections(source, output)
    with output.open() as fh:
        assert list(csv.reader(fh))[1:] == [
            ["setupapi.dev.log", "6", "8", ">>>  [USBSTOR, sample]", "t3", "t4"]
        ]


def test_amcache_mixed_schema(tmp_path):
    one = tmp_path / "containers.csv"
    two = tmp_path / "drivers.csv"
    one.write_text("IsActive,Name\nTrue,example\n")
    two.write_text("IsActive,Version\n3,001\n")
    db = tmp_path / "db"
    assert ingest_csv_to_duckdb(db, "amcache_entries", [one, two]) == 2
    assert query_duckdb_readonly(
        db, "SELECT Version FROM amcache_entries WHERE Version IS NOT NULL"
    )["rows"] == [["001"]]

def test_numeric_volume_serial_is_preserved(tmp_path):
    source = tmp_path / "shortcuts.csv"
    source.write_text("SourceFile,VolumeSerialNumber\nitem.lnk,00123456\n")
    db = tmp_path / "artifacts.duckdb"
    ingest_csv_to_duckdb(db, "lnk_entries", [source])
    assert query_duckdb_readonly(db, "SELECT VolumeSerialNumber FROM lnk_entries")[
        "rows"
    ] == [["00123456"]]


def test_directory_attempts_follow_commits_not_cache_hits(tmp_path, monkeypatch):
    import subprocess
    from dfworker.tools import list_directory, list_bodyfile

    db = init_case_db(tmp_path / "case.sqlite")
    db.executescript("""
        INSERT INTO cases VALUES ('c','Test','2026','ingesting');
        INSERT INTO evidence (case_id,evidence_id,label,host_path,format,image_path,
            image_sha256,image_size_bytes,created_at_utc,status)
            VALUES ('c','E001','Test','x','raw','x','digest',1,'2026','ingesting');
        INSERT INTO partitions (case_id,evidence_id,slot,start_sector,byte_offset,
            length_sectors,fs_type,description)
            VALUES ('c','E001','1',0,0,1,'NTFS','Test');
    """)
    runner = AuditedRunner(db, "c", evidence_id="E001")
    runner.intake_partition_id = 1
    image = tmp_path / "test.img"
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 1 if cmd[-1] == "3" else 0, stdout=b"", stderr=b""
    ))
    success, _ = list_directory(runner, image, 0)
    cached, _ = list_directory(runner, image, 0)
    assert success.audit_id == cached.audit_id
    failed, _ = list_directory(runner, image, 0, "3")
    assert failed.exit_code == 1
    db.execute("""CREATE TEMP TRIGGER refuse_link BEFORE UPDATE ON directory_attempts
        BEGIN SELECT RAISE(ABORT, 'link failed'); END""")
    with pytest.raises(sqlite3.IntegrityError, match="link failed"):
        list_directory(runner, image, 0, "4")
    db.execute("DROP TRIGGER refuse_link")
    retry, _ = list_directory(runner, image, 0, "4")
    assert [r[0] for r in db.execute("SELECT audit_id FROM directory_attempts ORDER BY id")] == [
        success.audit_id, failed.audit_id, None, retry.audit_id
    ]
    assert db.execute("SELECT count(*) FROM audit_log").fetchone()[0] == 3

    def full(*args):
        raise OSError("out of space")
    monkeypatch.setattr(runner, "_stream", full)
    with pytest.raises(OSError):
        list_bodyfile(runner, image, 0, tmp_path / "body.txt")
    assert db.execute("""SELECT l.exit_code FROM directory_attempts d JOIN audit_log l
        ON l.id=d.audit_id WHERE d.id=5""").fetchone()[0] == 1
    db.close()
