"""Typed read-only wrappers around The Sleuth Kit and EZ Tools."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import duckdb

from dfworker import gaps
from dfworker.audit import AuditedRunner, CommandResult, hash_file_all

EZTOOLS_ROOT = Path("/opt/eztools")
DEFAULT_RECMD_BATCH = EZTOOLS_ROOT / "RECmd" / "BatchExamples" / "Kroll_Batch.reb"
DEFAULT_EVTX_MAPS = EZTOOLS_ROOT / "EvtxECmd" / "Maps"

_MMLS_LINE_RE = re.compile(
    r"^\s*\d+:\s+(?P<slot>\S+)\s+(?P<start>\d+)\s+(?P<end>\d+)\s+(?P<length>\d+)\s+(?P<desc>.*)$"
)
_UNITS_RE = re.compile(r"Units are in (\d+)-byte sectors")
_FS_TYPE_RE = re.compile(r"File System Type:\s*(.+)")
_SECTOR_SIZE_RE = re.compile(r"Sector Size:\s*(\d+)")
_FLS_LINE_RE = re.compile(
    r"^(?P<entry_type>[a-zA-Z0-9/-]+)\s+(?P<deleted>\*\s+)?(?P<inode>[^:\s]+):\s+(?P<name>.+)$"
)

_SKIP_PART_PREFIXES = (
    "meta",
    "-------",
    "unallocated",
    "primary table",
    "extended table",
    "gpt header",
    "partition table",
    "safety table",
)


@dataclass(frozen=True)
class PartitionInfo:
    """Discovered disk partition and detected filesystem metadata."""

    slot: str
    start_sector: int
    byte_offset: int
    length_sectors: int
    fs_type: str
    description: str


@dataclass(frozen=True)
class FlsEntry:
    """Single directory entry parsed from fls output."""

    entry_type: str
    deleted: bool
    inode: str
    name: str

    @property
    def is_dir(self) -> bool:
        return self.entry_type.startswith("d/")


def parse_mmls_output(
    stdout: str,
    *,
    unallocated: list[tuple[int, int]] | None = None,
    issues: list[str] | None = None,
) -> tuple[int, list[dict]]:
    """Parse mmls output into (sector_size, partition_dicts) skipping non-data slots."""
    sector_size = 512
    units_match = _UNITS_RE.search(stdout)
    if units_match:
        sector_size = int(units_match.group(1))

    partitions: list[dict] = []
    for line in stdout.splitlines():
        match = _MMLS_LINE_RE.match(line)
        if not match:
            continue
        slot = match.group("slot")
        desc_clean = match.group("desc").strip()
        desc_lower = desc_clean.lower()
        first, last, count = (int(match.group(k)) for k in ("start", "end", "length"))
        if issues is not None and slot.lower() != "meta":
            if not count or last - first + 1 != count:
                issues.append(
                    f"Inconsistent sector range for {slot} at sector {first} (end {last}, length {count})."
                )
            if set(slot) != {"-"} and (
                desc_lower.startswith("hidden ")
                or re.search(r"\(0x1[1467bce]\)", desc_lower)
            ):
                issues.append(
                    f"Slot {slot} at sector {first} has a hidden partition type."
                )
        if (
            unallocated is not None
            and desc_lower == "unallocated"
            and set(slot) == {"-"}
        ):
            if count and last - first + 1 == count:
                unallocated.append((first, last + 1))
        if slot.lower() == "meta" or set(slot) == {"-"}:
            continue
        if any(desc_lower.startswith(prefix) for prefix in _SKIP_PART_PREFIXES):
            continue
        start_sector, length_sectors = first, count
        if length_sectors <= 0:
            continue
        partitions.append(
            {
                "slot": slot,
                "start_sector": start_sector,
                "byte_offset": start_sector * sector_size,
                "length_sectors": length_sectors,
                "description": desc_clean,
            }
        )
    return sector_size, partitions


def detect_fs_type(fsstat_stdout: str) -> tuple[str, int]:
    """Extract normalized filesystem type and sector size from fsstat output."""
    sector_size = 512
    sec_match = _SECTOR_SIZE_RE.search(fsstat_stdout)
    if sec_match:
        sector_size = int(sec_match.group(1))

    fs_match = _FS_TYPE_RE.search(fsstat_stdout)
    # -t prints a single token and avoids expensive full FAT chain enumeration.
    raw_type = fs_match.group(1).strip() if fs_match else fsstat_stdout.strip()
    if not re.fullmatch(r"[a-zA-Z0-9_+-]+", raw_type):
        return "UNKNOWN", sector_size
    upper = raw_type.upper()
    if "NTFS" in upper:
        return "NTFS", sector_size
    if "EXFAT" in upper:
        return "exFAT", sector_size
    if "FAT32" in upper:
        return "FAT32", sector_size
    if "FAT16" in upper:
        return "FAT16", sector_size
    if "FAT12" in upper:
        return "FAT12", sector_size
    return raw_type, sector_size


def parse_fls_lines(stdout: str) -> list[FlsEntry]:
    """Parse standard fls output lines into FlsEntry records."""
    entries: list[FlsEntry] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _FLS_LINE_RE.match(line)
        if not match:
            continue
        entries.append(
            FlsEntry(
                entry_type=match.group("entry_type"),
                deleted=bool(match.group("deleted")),
                inode=match.group("inode"),
                name=match.group("name").strip(),
            )
        )
    return entries


def discover_partitions(
    runner: AuditedRunner, image_path: Path, *, deep_scan=False, progress=None
) -> list[PartitionInfo]:
    """Discover partitions with mmls + fsstat, falling back to sector 0 for raw volumes."""
    mmls_res = runner.run("mmls", ["mmls", str(image_path)])
    discovered: list[PartitionInfo] = []

    if mmls_res.exit_code == 0:
        unallocated, issues = [], []
        mmls_sector_size, raw_parts = parse_mmls_output(
            mmls_res.stdout.decode("utf-8", errors="replace"),
            unallocated=unallocated,
            issues=issues,
        )
        for part in raw_parts:
            fs_res = runner.run(
                "fsstat",
                ["fsstat", "-t", "-o", str(part["start_sector"]), str(image_path)],
            )
            fs_type = "UNKNOWN"
            sector_size = mmls_sector_size
            if fs_res.exit_code == 0:
                fs_type, _ = detect_fs_type(
                    fs_res.stdout.decode("utf-8", errors="replace")
                )
            discovered.append(
                PartitionInfo(
                    slot=part["slot"],
                    start_sector=part["start_sector"],
                    byte_offset=part["start_sector"] * sector_size,
                    length_sectors=part["length_sectors"],
                    fs_type=fs_type,
                    description=part["description"],
                )
            )
        if unallocated or discovered or issues or deep_scan:
            aid, found = gaps.scan(
                runner,
                image_path,
                unallocated,
                discovered,
                mmls_sector_size,
                mmls_res.audit_id,
                deep=deep_scan,
                issues=issues,
                progress=progress,
            )
            for volume in found:
                start = volume["start_sector"]
                discovered.append(
                    PartitionInfo(
                        "unlisted",
                        start,
                        start * mmls_sector_size,
                        volume["length_sectors"],
                        volume["fs_type"],
                        f"Unlisted filesystem in unallocated space (audit #{aid})",
                    )
                )
        if discovered:
            return discovered

    elif deep_scan:
        gaps.scan(
            runner,
            image_path,
            [],
            [],
            512,
            mmls_res.audit_id,
            deep=True,
            issues=[
                "No readable partition table. Deep scan unavailable. Checking sector zero."
            ],
        )

    # Unpartitioned volume fallback
    fs_res = runner.run("fsstat", ["fsstat", "-t", "-o", "0", str(image_path)])
    if fs_res.exit_code == 0:
        fs_type, sector_size = detect_fs_type(
            fs_res.stdout.decode("utf-8", errors="replace")
        )
        length_sectors = image_path.stat().st_size // max(sector_size, 1)
        return [
            PartitionInfo(
                slot="0",
                start_sector=0,
                byte_offset=0,
                length_sectors=length_sectors,
                fs_type=fs_type,
                description=f"Raw volume ({fs_type})",
            )
        ]

    return []


def list_directory(
    runner: AuditedRunner,
    image_path: Path,
    start_sector: int,
    inode: str | None = None,
    recursive: bool = False,
) -> tuple[CommandResult, list[FlsEntry]]:
    """Run fls on a partition or specific directory inode."""
    cmd = ["fls", "-o", str(start_sector)]
    if recursive:
        cmd.append("-r")
    cmd.append(str(image_path))
    if inode:
        cmd.append(inode)
    res = runner.run("fls", cmd)
    entries = (
        parse_fls_lines(res.stdout.decode("utf-8", errors="replace"))
        if res.exit_code == 0
        else []
    )
    return res, entries


def list_bodyfile(
    runner: AuditedRunner,
    image_path: Path,
    start_sector: int,
    output_path: Path,
) -> CommandResult:
    """Run fls in bodyfile mode (-r -p -m /) and write output to output_path."""
    cmd = ["fls", "-r", "-p", "-m", "/", "-o", str(start_sector), str(image_path)]
    return runner.run("fls", cmd, output_path=output_path, stdout_to_file=output_path)


def get_inode_metadata(
    runner: AuditedRunner,
    image_path: Path,
    start_sector: int,
    inode: str,
) -> CommandResult:
    """Run istat on a specific inode to inspect timestamps, attributes, and data runs."""
    cmd = ["istat", "-o", str(start_sector), str(image_path), inode]
    return runner.run("istat", cmd)


def extract_inode(
    runner: AuditedRunner,
    image_path: Path,
    start_sector: int,
    inode: str,
    dest_path: Path,
) -> dict:
    """Extract a file or ADS via icat, compute SHA-256, and identify file type."""
    cmd = ["icat", "-o", str(start_sector), str(image_path), inode]
    res = runner.run("icat", cmd, output_path=dest_path, stdout_to_file=dest_path)
    if res.exit_code != 0 or not dest_path.exists():
        return {
            "ok": False,
            "audit_id": res.audit_id,
            "exit_code": res.exit_code,
            "stderr": res.stderr.decode("utf-8", errors="replace"),
        }

    file_res = runner.run("file", ["file", "-b", str(dest_path)])
    file_type = (
        file_res.stdout.decode("utf-8", errors="replace").strip()
        if file_res.exit_code == 0
        else "unknown"
    )
    hashes = hash_file_all(dest_path)
    return {
        "ok": True,
        "audit_id": res.audit_id,
        "local_path": str(dest_path),
        "md5": hashes["md5"],
        "sha1": hashes["sha1"],
        "sha256": hashes["sha256"],
        "size_bytes": dest_path.stat().st_size,
        "file_type": file_type,
    }


EXPECTED_EXTENSIONS_BY_MIME: dict[str, set[str]] = {
    "image/jpeg": {".jpg", ".jpeg", ".jpe", ".jfif"},
    "image/png": {".png"},
    "image/gif": {".gif"},
    "image/webp": {".webp"},
    "image/avif": {".avif"},
    "image/heic": {".heic", ".heif"},
    "image/bmp": {".bmp", ".dib"},
    "image/tiff": {".tif", ".tiff"},
    "application/pdf": {".pdf"},
    "application/x-7z-compressed": {".7z"},
    "application/zip": {".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".jar", ".apk"},
    "application/vnd.rar": {".rar"},
    "application/x-rar": {".rar"},
    "application/x-sqlite3": {".db", ".sqlite", ".sqlite3"},
    "application/x-dosexec": {".exe", ".dll", ".sys", ".scr", ".ocx"},
    "application/vnd.microsoft.portable-executable": {".exe", ".dll", ".sys", ".scr", ".ocx"},
    "video/mp4": {".mp4", ".m4v", ".mov"},
}


def detect_magic_mime(header: bytes) -> str | None:
    """Identify common forensic MIME types from leading magic bytes."""
    if len(header) >= 3 and header[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if len(header) >= 8 and header[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if len(header) >= 6 and header[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return "image/webp"
    if len(header) >= 12 and header[4:8] == b"ftyp":
        brand = header[8:12]
        if brand in (b"avif", b"avis"):
            return "image/avif"
        if brand in (b"heic", b"heix", b"mif1", b"msf1"):
            return "image/heic"
        if brand in (b"isom", b"mp41", b"mp42", b"M4V "):
            return "video/mp4"
    if len(header) >= 2 and header[:2] == b"BM":
        return "image/bmp"
    if len(header) >= 4 and header[:4] in (b"II*\x00", b"MM\x00*"):
        return "image/tiff"
    if len(header) >= 5 and header[:5] == b"%PDF-":
        return "application/pdf"
    if len(header) >= 6 and header[:6] == b"7z\xbc\xaf\x27\x1c":
        return "application/x-7z-compressed"
    if len(header) >= 4 and header[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "application/zip"
    if len(header) >= 7 and header[:7] in (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01"):
        return "application/vnd.rar"
    if len(header) >= 16 and header[:16] == b"SQLite format 3\x00":
        return "application/x-sqlite3"
    if len(header) >= 2 and header[:2] == b"MZ":
        return "application/x-dosexec"
    return None


def detect_mime_from_header(header: bytes, fallback_bytes: bytes | None = None) -> str:
    """Detect MIME type from magic bytes first, falling back to `file --mime-type`."""
    magic = detect_magic_mime(header)
    if magic:
        return magic
    sample = fallback_bytes if fallback_bytes is not None else header
    if not sample:
        return "application/x-empty"
    try:
        proc = subprocess.run(
            ["file", "-b", "--mime-type", "-"],
            input=sample,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            mime = proc.stdout.decode("utf-8", errors="replace").strip().split(";")[0].strip()
            if mime:
                return mime
    except OSError:
        pass
    return "application/octet-stream"


def is_extension_mismatch(filename: str, detected_mime: str) -> bool:
    """Return True when detected_mime maps to known extensions and filename uses another extension."""
    expected = EXPECTED_EXTENSIONS_BY_MIME.get(detected_mime.lower())
    if not expected:
        return False
    ext = Path(filename).suffix.lower()
    if not ext:
        return False
    return ext not in expected


def normalize_mft_prefix(path_prefix: str) -> str:
    """Normalize a path prefix into MFTECmd ParentPath format (e.g. .\\Program Files (x68))."""
    cleaned = path_prefix.strip().replace("/", "\\")
    if not cleaned:
        raise ValueError("path_prefix cannot be empty")
    cleaned = re.sub(r"^[A-Za-z]:", "", cleaned).strip("\\")
    if cleaned in {"", "."}:
        return "."
    if cleaned.startswith(".\\"):
        return cleaned
    return f".\\{cleaned}"


def _build_duplicate_groups(records: list[dict]) -> list[dict]:
    by_sha256: dict[str, list[dict]] = {}
    for rec in records:
        sha = rec.get("sha256")
        if sha:
            by_sha256.setdefault(sha, []).append(rec)
    groups: list[dict] = []
    for sha, items in by_sha256.items():
        if len(items) < 2:
            continue
        first = items[0]
        groups.append(
            {
                "sha256": sha,
                "md5": first["md5"],
                "sha1": first["sha1"],
                "detected_mime": first["detected_mime"],
                "size_bytes": first["size_bytes"],
                "count": len(items),
                "paths": [it.get("full_path") or it.get("member_path") for it in items],
            }
        )
    groups.sort(key=lambda g: (-g["count"], g["sha256"]))
    return groups


def hash_and_identify_directory(
    runner: AuditedRunner,
    case_dir: Path,
    image_path: Path,
    partition_id: int,
    start_sector: int,
    path_prefix: str,
    max_files: int = 200,
) -> dict:
    """Stream every file under path_prefix via icat, compute MD5/SHA1/SHA256, and detect MIME mismatches."""
    if max_files < 1 or max_files > 500:
        raise ValueError("max_files must be between 1 and 500")
    norm_prefix = normalize_mft_prefix(path_prefix)
    duckdb_path = case_dir / "artifacts.duckdb"
    if not duckdb_path.is_file():
        raise FileNotFoundError(f"DuckDB database not found: {duckdb_path}")

    started = time.monotonic()
    d_conn = duckdb.connect(str(duckdb_path), read_only=True)
    try:
        prefix = "/" if norm_prefix == "." else norm_prefix[1:].replace("\\", "/") + "/"
        where_sql = """partition_id=? AND starts_with(lower(name),lower(?))
            AND mode LIKE 'r/r%' AND NOT ends_with(name, ' (deleted)')
            AND NOT ends_with(name, ' ($FILE_NAME)')
            AND name NOT IN ('/$ALLOC_BITMAP','/$UPCASE_TABLE')
            AND NOT (starts_with(name, '/$') AND inode LIKE '%-%'
                     AND try_cast(split_part(inode, '-', 1) AS BIGINT) < 16)"""
        params = [partition_id, prefix]
        total_matching = d_conn.execute(
            f"SELECT COUNT(*) FROM filesystem_entries WHERE {where_sql}", params
        ).fetchone()[0]
        rows = d_conn.execute(
            f"""SELECT inode, name, size_bytes FROM filesystem_entries
                WHERE {where_sql} ORDER BY name, inode LIMIT ?""",
            [*params, max_files],
        ).fetchall()
    finally:
        d_conn.close()

    files: list[dict] = []
    extension_mismatches: list[dict] = []
    by_detected_mime: dict[str, int] = {}
    errors: list[dict] = []

    for entry_number, full_path, mft_size in rows:
        file_name = Path(full_path).name
        ext = Path(file_name).suffix.lower()
        proc = subprocess.Popen(
            ["icat", "-o", str(start_sector), str(image_path), str(entry_number)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        md5_h = hashlib.md5()
        sha1_h = hashlib.sha1()
        sha256_h = hashlib.sha256()
        header = bytearray()
        total_read = 0
        assert proc.stdout is not None
        while True:
            chunk = proc.stdout.read(262144)
            if not chunk:
                break
            total_read += len(chunk)
            if len(header) < 4096:
                header.extend(chunk[: 4096 - len(header)])
            md5_h.update(chunk)
            sha1_h.update(chunk)
            sha256_h.update(chunk)
        _, stderr_bytes = proc.communicate()

        if proc.returncode != 0 or mft_size is None or total_read != int(mft_size):
            errors.append(
                {
                    "reason": "icat failed"
                    if proc.returncode
                    else "Indexed size differs from bytes read",
                    "indexed_size_bytes": mft_size,
                    "size_bytes": total_read,
                    "entry_number": str(entry_number),
                    "full_path": full_path,
                    "exit_code": proc.returncode,
                    "stderr": stderr_bytes.decode("utf-8", errors="replace").strip(),
                }
            )
            continue

        detected_mime = detect_mime_from_header(bytes(header))
        mismatch = is_extension_mismatch(file_name, detected_mime)
        rec = {
            "entry_number": str(entry_number),
            "full_path": full_path,
            "file_name": file_name,
            "extension": ext,
            "size_bytes": total_read,
            "indexed_size_bytes": int(mft_size) if mft_size is not None else None,
            "md5": md5_h.hexdigest(),
            "sha1": sha1_h.hexdigest(),
            "sha256": sha256_h.hexdigest(),
            "detected_mime": detected_mime,
            "extension_mismatch": mismatch,
        }
        files.append(rec)
        by_detected_mime[detected_mime] = by_detected_mime.get(detected_mime, 0) + 1
        if mismatch:
            extension_mismatches.append(
                {
                    "entry_number": rec["entry_number"],
                    "full_path": full_path,
                    "extension": ext,
                    "detected_mime": detected_mime,
                    "size_bytes": total_read,
                    "md5": rec["md5"],
                    "sha1": rec["sha1"],
                    "sha256": rec["sha256"],
                }
            )

    duplicate_groups = _build_duplicate_groups(files)
    duration_ms = int((time.monotonic() - started) * 1000)
    payload = {
        "partition_id": partition_id,
        "evidence_id": runner.evidence_id,
        "normalized_prefix": norm_prefix,
        "total_matching_files": total_matching,
        "total_files_scanned": len(files),
        "truncated": total_matching > max_files,
        "unique_md5_count": len({f["md5"] for f in files}),
        "unique_sha1_count": len({f["sha1"] for f in files}),
        "unique_sha256_count": len({f["sha256"] for f in files}),
        "by_detected_mime": by_detected_mime,
        "extension_mismatch_count": len(extension_mismatches),
        "extension_mismatches": extension_mismatches,
        "duplicate_group_count": len(duplicate_groups),
        "duplicate_groups": duplicate_groups,
        "files": files,
        "errors": errors,
    }
    audit_id = runner.record_custom(
        tool_name="hash_and_identify_directory",
        command_line=f"hash_and_identify_directory partition_id={partition_id} prefix={norm_prefix} max_files={max_files}",
        args_obj={"partition_id": partition_id, "path_prefix": path_prefix, "max_files": max_files},
        exit_code=0 if not errors else 1,
        output_bytes=json.dumps(payload).encode("utf-8"),
        duration_ms=duration_ms,
    )
    # Preserve the exact hashed payload for human and agent scans alike.
    runner.conn.execute("CREATE TABLE IF NOT EXISTS audit_results (audit_id INTEGER PRIMARY KEY, payload TEXT)")
    runner.conn.execute(
        "INSERT INTO audit_results VALUES (?,?)", (audit_id, json.dumps(payload))
    )
    runner.conn.execute("""CREATE TABLE IF NOT EXISTS file_signatures (
        partition_id INTEGER, inode TEXT, name TEXT, sha256 TEXT, detected_mime TEXT,
        mismatch INTEGER, audit_id INTEGER, PRIMARY KEY(partition_id,inode,name))""")
    # A failed reread invalidates the current signature, never its audit history.
    runner.conn.executemany(
        "DELETE FROM file_signatures WHERE partition_id=? AND inode=? AND name=?",
        [(partition_id, e["entry_number"], e["full_path"]) for e in errors],
    )
    runner.conn.executemany(
        "INSERT OR REPLACE INTO file_signatures VALUES (?,?,?,?,?,?,?)",
        [
            (
                partition_id,
                f["entry_number"],
                f["full_path"],
                f["sha256"],
                f["detected_mime"],
                f["extension_mismatch"],
                audit_id,
            )
            for f in files
        ],
    )
    runner.conn.commit()
    payload["audit_id"] = audit_id
    return payload


def _resolve_extracted_path(case_dir: Path, stored_local_path: str) -> Path:
    extracted_root = (case_dir / "extracted").resolve()
    if stored_local_path.startswith("/case/"):
        candidate = (case_dir / stored_local_path[len("/case/") :]).resolve()
    else:
        candidate = Path(stored_local_path).resolve()
    candidate.relative_to(extracted_root)
    return candidate


def inspect_archive_file(
    runner: AuditedRunner,
    conn: sqlite3.Connection,
    case_dir: Path,
    case_id: str,
    extracted_file_id: int,
    extract_members: list[str] | None = None,
    max_members: int = 200,
) -> dict:
    """Unpack an extracted archive safely in temp, hash/identify all members, and optionally extract selected members."""
    if max_members < 1 or max_members > 500:
        raise ValueError("max_members must be between 1 and 500")

    row = conn.execute(
        "SELECT * FROM extracted_files WHERE id = ? AND case_id = ?",
        (extracted_file_id, case_id),
    ).fetchone()
    if row is None:
        raise FileNotFoundError(f"extracted_file_id {extracted_file_id} not found")

    archive_path = _resolve_extracted_path(case_dir, row["local_path"])
    if not archive_path.is_file():
        raise FileNotFoundError(f"Extracted archive missing on disk: {archive_path}")

    started = time.monotonic()
    requested = {m.strip().replace("\\", "/").lstrip("./") for m in (extract_members or []) if m.strip()}
    members: list[dict] = []
    extension_mismatches: list[dict] = []
    by_detected_mime: dict[str, int] = {}
    extracted_outputs: list[dict] = []

    with tempfile.TemporaryDirectory(prefix="dfarchive_") as tmpdir:
        proc = subprocess.run(
            ["7z", "x", "-y", "-bd", "-p", f"-o{tmpdir}", str(archive_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            duration_ms = int((time.monotonic() - started) * 1000)
            err_payload = {
                "ok": False,
                "extracted_file_id": extracted_file_id,
                "original_path": row["original_path"],
                "exit_code": proc.returncode,
                "error": proc.stderr.strip() or proc.stdout.strip() or "Failed to unpack archive",
            }
            audit_id = runner.record_custom(
                tool_name="inspect_archive",
                command_line=f"7z x id={extracted_file_id} path={archive_path}",
                args_obj={"extracted_file_id": extracted_file_id, "extract_members": sorted(requested)},
                exit_code=proc.returncode,
                output_bytes=json.dumps(err_payload).encode("utf-8"),
                duration_ms=duration_ms,
                output_path=row["local_path"],
            )
            err_payload["audit_id"] = audit_id
            return err_payload

        tmp_root = Path(tmpdir)
        all_files = sorted(
            [p for p in tmp_root.rglob("*") if p.is_file() and not p.is_symlink()],
            key=lambda p: p.relative_to(tmp_root).as_posix(),
        )
        total_members = len(all_files)
        partition_id = int(row["partition_id"])

        for file_path in all_files[:max_members]:
            rel_posix = file_path.relative_to(tmp_root).as_posix()
            st = file_path.stat()
            hashes = hash_file_all(file_path)
            with file_path.open("rb") as fh:
                head = fh.read(4096)
            detected_mime = detect_mime_from_header(head)
            mismatch = is_extension_mismatch(file_path.name, detected_mime)
            mod_utc = dt.datetime.fromtimestamp(st.st_mtime, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

            rec = {
                "member_path": rel_posix,
                "file_name": file_path.name,
                "extension": file_path.suffix.lower(),
                "size_bytes": st.st_size,
                "modified_utc": mod_utc,
                "md5": hashes["md5"],
                "sha1": hashes["sha1"],
                "sha256": hashes["sha256"],
                "detected_mime": detected_mime,
                "extension_mismatch": mismatch,
            }
            members.append(rec)
            by_detected_mime[detected_mime] = by_detected_mime.get(detected_mime, 0) + 1
            if mismatch:
                extension_mismatches.append(
                    {
                        "member_path": rel_posix,
                        "extension": rec["extension"],
                        "detected_mime": detected_mime,
                        "size_bytes": st.st_size,
                        "md5": hashes["md5"],
                        "sha1": hashes["sha1"],
                        "sha256": hashes["sha256"],
                    }
                )

            if rel_posix in requested:
                dest_dir = case_dir / "extracted" / f"p{partition_id}" / f"archive_{extracted_file_id}"
                dest_dir.mkdir(parents=True, exist_ok=True)
                safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", rel_posix.replace("/", "__"))
                dest_path = dest_dir / safe_name
                shutil.copy2(file_path, dest_path)

                file_desc_proc = subprocess.run(["file", "-b", str(dest_path)], capture_output=True, text=True, check=False)
                file_type = file_desc_proc.stdout.strip() if file_desc_proc.returncode == 0 else detected_mime
                orig_member_path = f"{row['original_path']}::{rel_posix}"
                cur = conn.execute(
                    """
                    INSERT INTO extracted_files (
                        case_id, partition_id, inode, original_path,
                        local_path, sha256, size_bytes, file_type, audit_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        case_id,
                        partition_id,
                        f"{row['inode']}:{rel_posix}",
                        orig_member_path,
                        str(dest_path),
                        hashes["sha256"],
                        st.st_size,
                        file_type,
                        int(row["audit_id"]),
                    ),
                )
                conn.commit()
                extracted_outputs.append(
                    {
                        "member_path": rel_posix,
                        "extracted_file_id": int(cur.lastrowid),
                        "local_path": str(dest_path),
                        "md5": hashes["md5"],
                        "sha1": hashes["sha1"],
                        "sha256": hashes["sha256"],
                        "detected_mime": detected_mime,
                        "size_bytes": st.st_size,
                    }
                )

    duplicate_groups = _build_duplicate_groups(members)
    duration_ms = int((time.monotonic() - started) * 1000)
    payload = {
        "ok": True,
        "extracted_file_id": extracted_file_id,
        "original_path": row["original_path"],
        "total_members": total_members,
        "inspected_members": len(members),
        "truncated": total_members > max_members,
        "unique_md5_count": len({m["md5"] for m in members}),
        "unique_sha1_count": len({m["sha1"] for m in members}),
        "unique_sha256_count": len({m["sha256"] for m in members}),
        "by_detected_mime": by_detected_mime,
        "extension_mismatch_count": len(extension_mismatches),
        "extension_mismatches": extension_mismatches,
        "duplicate_group_count": len(duplicate_groups),
        "duplicate_groups": duplicate_groups,
        "members": members,
        "extracted_members": extracted_outputs,
    }
    audit_id = runner.record_custom(
        tool_name="inspect_archive",
        command_line=f"7z x id={extracted_file_id} path={archive_path}",
        args_obj={
            "extracted_file_id": extracted_file_id,
            "extract_members": sorted(requested),
            "max_members": max_members,
        },
        exit_code=0,
        output_bytes=json.dumps(payload).encode("utf-8"),
        duration_ms=duration_ms,
        output_path=row["local_path"],
    )
    payload["audit_id"] = audit_id
    return payload


def _collect_csvs(out_dir: Path) -> list[Path]:
    if not out_dir.exists():
        return []
    return sorted(out_dir.glob("*.csv"))


def run_mftecmd(runner: AuditedRunner, target_path: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run MFTECmd against an extracted $MFT or $J file."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "MFTECmd" / "MFTECmd.dll"
    cmd = ["dotnet", str(dll), "-f", str(target_path), "--csv", str(out_dir)]
    res = runner.run("MFTECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_recmd(
    runner: AuditedRunner,
    hive_path: Path,
    out_dir: Path,
    batch_file: Path | None = None,
    key_path: str | None = None,
) -> tuple[CommandResult, list[Path]]:
    """Run RECmd against a Registry hive file or directory."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "RECmd" / "RECmd.dll"
    cmd = ["dotnet", str(dll)]
    if hive_path.is_dir():
        cmd.extend(["-d", str(hive_path)])
    else:
        cmd.extend(["-f", str(hive_path)])

    if key_path:
        cmd.extend(["--kn", key_path])
    else:
        batch = batch_file or DEFAULT_RECMD_BATCH
        if batch.exists():
            cmd.extend(["--bn", str(batch)])

    cmd.extend(["--nl", "--csv", str(out_dir)])
    res = runner.run("RECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_evtxecmd(runner: AuditedRunner, evtx_dir: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run EvtxECmd across a directory of .evtx logs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "EvtxECmd" / "EvtxECmd.dll"
    cmd = ["dotnet", str(dll), "-d", str(evtx_dir), "--csv", str(out_dir)]
    if DEFAULT_EVTX_MAPS.exists():
        cmd.extend(["--maps", str(DEFAULT_EVTX_MAPS)])
    res = runner.run("EvtxECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_pecmd(runner: AuditedRunner, prefetch_dir: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run PECmd across a directory of Prefetch (.pf) files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "PECmd" / "PECmd.dll"
    cmd = ["dotnet", str(dll), "-d", str(prefetch_dir), "--csv", str(out_dir)]
    res = runner.run("PECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_lecmd(runner: AuditedRunner, lnk_dir: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run LECmd across a directory of .lnk files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "LECmd" / "LECmd.dll"
    cmd = ["dotnet", str(dll), "-d", str(lnk_dir), "--csv", str(out_dir)]
    res = runner.run("LECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_amcache_parser(runner: AuditedRunner, amcache_file: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run AmcacheParser against an extracted Amcache.hve."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "AmcacheParser" / "AmcacheParser.dll"
    cmd = ["dotnet", str(dll), "-f", str(amcache_file), "--csv", str(out_dir)]
    res = runner.run("AmcacheParser", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_jlecmd(runner: AuditedRunner, jumplist_dir: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run JLECmd across a directory of Jump List files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "JLECmd" / "JLECmd.dll"
    cmd = ["dotnet", str(dll), "-d", str(jumplist_dir), "--csv", str(out_dir), "-q"]
    res = runner.run("JLECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_appcompatcache_parser(
    runner: AuditedRunner, system_hive: Path, out_dir: Path
) -> tuple[CommandResult, list[Path]]:
    """Run AppCompatCacheParser (ShimCache) against an extracted SYSTEM hive."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "AppCompatCacheParser" / "AppCompatCacheParser.dll"
    cmd = ["dotnet", str(dll), "-f", str(system_hive), "--nl", "--csv", str(out_dir)]
    res = runner.run("AppCompatCacheParser", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_sbecmd(runner: AuditedRunner, hive_dir: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run SBECmd (ShellBags) across a directory of Registry hives."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "SBECmd" / "SBECmd.dll"
    cmd = ["dotnet", str(dll), "-d", str(hive_dir), "--nl", "--dedupe", "--csv", str(out_dir)]
    res = runner.run("SBECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_rbcmd(runner: AuditedRunner, recycle_dir: Path, out_dir: Path) -> tuple[CommandResult, list[Path]]:
    """Run RBCmd across a directory of extracted $I Recycle Bin metadata files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "RBCmd" / "RBCmd.dll"
    cmd = ["dotnet", str(dll), "-d", str(recycle_dir), "-q", "--csv", str(out_dir)]
    res = runner.run("RBCmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)


def run_srumecmd(
    runner: AuditedRunner,
    sru_file: Path,
    out_dir: Path,
    software_hive: Path | None = None,
) -> tuple[CommandResult, list[Path]]:
    """Run SrumECmd against an extracted SRUDB.dat and optional SOFTWARE hive."""
    out_dir.mkdir(parents=True, exist_ok=True)
    temp_dir = Path("/tmp/srum_temp")
    temp_dir.mkdir(parents=True, exist_ok=True)
    dll = EZTOOLS_ROOT / "SrumECmd" / "SrumECmd.dll"
    cmd = ["dotnet", str(dll), "-f", str(sru_file), "--csv", str(out_dir), "--temp", str(temp_dir)]
    if software_hive is not None and software_hive.is_file():
        cmd.extend(["-r", str(software_hive)])
    res = runner.run("SrumECmd", cmd, output_path=out_dir)
    return res, _collect_csvs(out_dir)
