"""Baseline deterministic intake pipeline for disk images."""

from __future__ import annotations

import csv
import datetime as dt
import json
import os
import re
import sqlite3
import sys
import time
import uuid
from contextlib import ExitStack, closing
from pathlib import Path

import duckdb

from dfworker.application_intake import index_applications
from dfworker.applications import parse_browser_history_db as parse_browser_history_db
from dfworker.audit import AuditedRunner, sha256_file, utc_now_iso
from dfworker.db import ingest_csv_to_duckdb, init_case_db, list_duckdb_tables
from dfworker.volume import record_volume
from dfworker.storage import FULL_MESSAGE, StorageSignal, check_space, storage_failure
from dfworker.tasks import index_tasks
from dfworker.tools import (
    FlsEntry,
    PartitionInfo,
    discover_partitions,
    extract_inode,
    list_bodyfile,
    list_directory,
    run_amcache_parser,
    run_appcompatcache_parser,
    run_evtxecmd,
    run_jlecmd,
    run_lecmd,
    run_mftecmd,
    run_pecmd,
    run_rbcmd,
    run_recmd,
    run_sbecmd,
)

SUPPORTED_FS = {"NTFS", "FAT12", "FAT16", "FAT32", "exFAT"}
CORE_SYSTEM_HIVES = {"SYSTEM", "SOFTWARE", "SAM", "SECURITY"}


def _log_progress(message: str) -> None:
    """Emit intake progress lines to stderr so stdout stays strictly JSON."""
    print(f"[intake] {message}", file=sys.stderr, flush=True)


def _epoch_to_iso(epoch_str: str) -> str:
    try:
        val = int(epoch_str)
    except ValueError:
        return ""
    if val <= 0:
        return ""
    return dt.datetime.fromtimestamp(val, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def bodyfile_to_csv(bodyfile_path: Path, csv_path: Path, partition_id: int) -> int:
    """Convert TSK fls bodyfile output into a structured CSV for DuckDB ingestion."""
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    row_count = 0
    with (
        bodyfile_path.open("r", encoding="utf-8", errors="replace") as src,
        csv_path.open("w", encoding="utf-8", newline="") as dst,
    ):
        writer = csv.writer(dst)
        writer.writerow(
            [
                "partition_id",
                "md5",
                "name",
                "inode",
                "mode",
                "uid",
                "gid",
                "size_bytes",
                "atime_utc",
                "mtime_utc",
                "ctime_utc",
                "crtime_utc",
            ]
        )
        for line in src:
            line = line.rstrip("\r\n")
            if not line:
                continue
            parts = line.split("|")
            if len(parts) < 11:
                continue
            # Handle rare '|' inside filenames by slicing from both ends
            md5 = parts[0]
            tail = parts[-9:]
            name = "|".join(parts[1:-9])
            inode, mode, uid, gid, size_b, atime, mtime, ctime, crtime = tail
            writer.writerow(
                [
                    partition_id,
                    md5,
                    name,
                    inode,
                    mode,
                    uid,
                    gid,
                    size_b,
                    _epoch_to_iso(atime),
                    _epoch_to_iso(mtime),
                    _epoch_to_iso(ctime),
                    _epoch_to_iso(crtime),
                ]
            )
            row_count += 1
    return row_count


def _find_entry(entries: list[FlsEntry], name_lower: str, require_dir: bool | None = None) -> FlsEntry | None:
    for entry in entries:
        if entry.deleted:
            continue
        if entry.name.lower() != name_lower:
            continue
        if require_dir is True and not entry.is_dir:
            continue
        if require_dir is False and entry.is_dir:
            continue
        return entry
    return None


def _resolve_dir_inode(
    runner: AuditedRunner,
    image_path: Path,
    start_sector: int,
    segments: list[str],
) -> tuple[str | None, list[FlsEntry]]:
    """Traverse NTFS directories case-insensitively using fls."""
    current_inode: str | None = None
    entries: list[FlsEntry] = []
    for idx, seg in enumerate(segments):
        res, entries = list_directory(runner, image_path, start_sector, inode=current_inode)
        if res.exit_code != 0:
            return None, []
        match = _find_entry(entries, seg.lower(), require_dir=True)
        if match is None:
            return None, []
        current_inode = match.inode
        if idx == len(segments) - 1:
            res, entries = list_directory(runner, image_path, start_sector, inode=current_inode)
            if res.exit_code != 0:
                return current_inode, []
            return current_inode, entries
    return current_inode, entries


def _safe_filename(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)


def _record_extracted(
    conn: sqlite3.Connection,
    case_id: str,
    partition_id: int,
    inode: str,
    original_path: str,
    info: dict,
) -> None:
    conn.execute(
        """
        INSERT INTO extracted_files (
            case_id, partition_id, inode, original_path,
            local_path, sha256, size_bytes, file_type, audit_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            case_id,
            partition_id,
            inode,
            original_path,
            info["local_path"],
            info["sha256"],
            info["size_bytes"],
            info["file_type"],
            info["audit_id"],
        ),
    )
    conn.commit()


def _extract_and_record(
    conn: sqlite3.Connection,
    runner: AuditedRunner,
    case_id: str,
    partition_id: int,
    image_path: Path,
    start_sector: int,
    inode: str,
    original_path: str,
    dest_path: Path,
) -> bool:
    info = extract_inode(runner, image_path, start_sector, inode, dest_path)
    if not info.get("ok"):
        return False
    _record_extracted(conn, case_id, partition_id, inode, original_path, info)
    runner.extracted_count += 1
    if runner.extracted_count % 50 == 0:
        _log_progress(f"{runner.evidence_id} · {runner.extracted_count} files extracted")
    return True


def setupapi_usb_sections(source: Path, output: Path) -> None:
    """Keep local SetupAPI timestamps and line numbers for manual verification."""
    with source.open("rb") as fh:
        encoding = "utf-16" if fh.read(2) in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    output.parent.mkdir(parents=True, exist_ok=True)
    with (
        source.open(encoding=encoding, errors="replace") as lines,
        output.open("w", encoding="utf-8", newline="") as out,
    ):
        writer = csv.writer(out)
        writer.writerow(["SourceFile", "HeaderLine", "EndLine", "Section", "StartLocal", "EndLocal"])
        section = start = ""
        for number, raw in enumerate(lines, 1):
            line = raw.strip()
            if re.match(r">>>\s*\[", line):
                section = line if "usb" in line.lower() else ""
                first = number
                start = ""
            elif section and line.startswith(">>>") and "Section start " in line:
                start = line.split("Section start ", 1)[1]
            elif section and line.startswith("<<<") and "Section end " in line:
                if start:
                    writer.writerow(
                        [
                            source.name,
                            first,
                            number,
                            section,
                            start,
                            line.split("Section end ", 1)[1],
                        ]
                    )
                section = start = ""


def index_windows_csv(runner, partition_id, db, table, files, parser=None):
    runner.check_cancelled()
    started = time.monotonic()
    info = {
        "partition": partition_id,
        "table": table,
        "files": [str(f) for f in files],
    }
    if parser is not None:
        info.update(parser_audit_id=parser.audit_id, parser_exit=parser.exit_code)
    try:
        if not files and table in {
            "mft_entries",
            "usn_journal",
            "evtx_records",
            "registry_entries",
        }:
            raise csv.Error("Parser produced no CSV")
        rows = ingest_csv_to_duckdb(
            db,
            table,
            files,
            append=True,
            import_info=info,
            evidence_id=runner.evidence_id,
            partition_id=partition_id,
        )
        info["rows"] = rows
        message = f"{rows} rows indexed" if files else "No CSV output"
    except (
        duckdb.InvalidInputException,
        duckdb.ConversionException,
        duckdb.BinderException,
        duckdb.ParserException,
        csv.Error,
        UnicodeError,
    ) as exc:
        # Preserve raw CSVs for review. Never discard individual malformed records.
        message = (
            f"CSV import failed ({type(exc).__name__})"
            if files
            else "Parser produced no CSV"
        )
        info["error"] = message
    runner.record_custom(
        "index_csv",
        f"index_csv p{partition_id} {table}",
        info,
        int("error" in info),
        message.encode(),
        int((time.monotonic() - started) * 1000),
    )
    _log_progress(f"Partition p{partition_id}: {table} · {message}")


def _process_ntfs_partition(
    conn: sqlite3.Connection,
    runner: AuditedRunner,
    case_id: str,
    partition_id: int,
    part: PartitionInfo,
    image_path: Path,
    case_dir: Path,
    duckdb_path: Path,
) -> None:
    part_extract_dir = case_dir / "extracted" / f"p{partition_id}"
    parsed_dir = case_dir / "parsed" / f"p{partition_id}"
    start_sector = part.start_sector

    _, root_entries = list_directory(runner, image_path, start_sector)

    # 1. Extract and parse $MFT
    _log_progress(f"Partition p{partition_id}: extracting and parsing $MFT with MFTECmd...")
    mft_entry = _find_entry(root_entries, "$mft", require_dir=False)
    mft_inode = mft_entry.inode if mft_entry else "0-128-1"
    mft_dest = part_extract_dir / "ntfs" / "$MFT"
    if _extract_and_record(
        conn, runner, case_id, partition_id, image_path, start_sector, mft_inode, "/$MFT", mft_dest
    ):
        parser, csvs = run_mftecmd(runner, mft_dest, parsed_dir / "mft")
        index_windows_csv(runner, partition_id, duckdb_path, "mft_entries", csvs, parser)

    # 2. Extract and parse $Extend/$UsnJrnl:$J if present
    _, extend_entries = _resolve_dir_inode(runner, image_path, start_sector, ["$Extend"])
    usn_j = _find_entry(extend_entries, "$usnjrnl:$j", require_dir=False)
    if usn_j:
        _log_progress(f"Partition p{partition_id}: extracting and parsing $UsnJrnl:$J...")
        usn_dest = part_extract_dir / "ntfs" / "$UsnJrnl_J"
        if _extract_and_record(
            conn,
            runner,
            case_id,
            partition_id,
            image_path,
            start_sector,
            usn_j.inode,
            "/$Extend/$UsnJrnl:$J",
            usn_dest,
        ):
            parser, csvs = run_mftecmd(runner, usn_dest, parsed_dir / "usn")
            index_windows_csv(runner, partition_id, duckdb_path, "usn_journal", csvs, parser)

    # 3. Extract system Registry hives
    hive_dir = part_extract_dir / "registry"
    _, config_entries = _resolve_dir_inode(
        runner, image_path, start_sector, ["Windows", "System32", "config"]
    )
    for entry in config_entries:
        if entry.deleted or entry.is_dir:
            continue
        if entry.name.upper() in CORE_SYSTEM_HIVES:
            _extract_and_record(
                conn,
                runner,
                case_id,
                partition_id,
                image_path,
                start_sector,
                entry.inode,
                f"/Windows/System32/config/{entry.name}",
                hive_dir / f"system_{entry.name}",
            )

    # 4. Extract per-user hives, LNKs, Jump Lists, Browser DBs, and PowerShell history
    lnk_dir = part_extract_dir / "lnk"
    jumplist_dir = part_extract_dir / "jumplists"
    ps_dir = part_extract_dir / "powershell"

    _, users_entries = _resolve_dir_inode(runner, image_path, start_sector, ["Users"])
    _log_progress(f"Partition p{partition_id}: extracting registry and user artifacts...")
    for user_entry in users_entries:
        if user_entry.deleted or not user_entry.is_dir:
            continue
        if user_entry.name in {".", ".."}:
            continue
        username = _safe_filename(user_entry.name)
        _, user_root = list_directory(runner, image_path, start_sector, inode=user_entry.inode)
        ntuser = _find_entry(user_root, "ntuser.dat", require_dir=False)
        if ntuser:
            _extract_and_record(
                conn,
                runner,
                case_id,
                partition_id,
                image_path,
                start_sector,
                ntuser.inode,
                f"/Users/{user_entry.name}/NTUSER.DAT",
                hive_dir / f"{username}_NTUSER.DAT",
            )

        _, usrclass_dir = _resolve_dir_inode(
            runner,
            image_path,
            start_sector,
            ["Users", user_entry.name, "AppData", "Local", "Microsoft", "Windows"],
        )
        usrclass = _find_entry(usrclass_dir, "usrclass.dat", require_dir=False)
        if usrclass:
            _extract_and_record(
                conn,
                runner,
                case_id,
                partition_id,
                image_path,
                start_sector,
                usrclass.inode,
                f"/Users/{user_entry.name}/AppData/Local/Microsoft/Windows/UsrClass.dat",
                hive_dir / f"{username}_UsrClass.dat",
            )

        _, recent_dir = _resolve_dir_inode(
            runner,
            image_path,
            start_sector,
            ["Users", user_entry.name, "AppData", "Roaming", "Microsoft", "Windows", "Recent"],
        )
        for lnk in recent_dir:
            if not lnk.deleted and not lnk.is_dir and lnk.name.lower().endswith(".lnk"):
                _extract_and_record(
                    conn,
                    runner,
                    case_id,
                    partition_id,
                    image_path,
                    start_sector,
                    lnk.inode,
                    f"/Users/{user_entry.name}/AppData/Roaming/Microsoft/Windows/Recent/{lnk.name}",
                    lnk_dir / f"{username}_{_safe_filename(lnk.name)}",
                )

        for jl_subdir, jl_ext in (
            ("AutomaticDestinations", ".automaticdestinations-ms"),
            ("CustomDestinations", ".customdestinations-ms"),
        ):
            _, jl_entries = _resolve_dir_inode(
                runner,
                image_path,
                start_sector,
                ["Users", user_entry.name, "AppData", "Roaming", "Microsoft", "Windows", "Recent", jl_subdir],
            )
            for jl in jl_entries:
                if not jl.deleted and not jl.is_dir and jl.name.lower().endswith(jl_ext):
                    _extract_and_record(
                        conn,
                        runner,
                        case_id,
                        partition_id,
                        image_path,
                        start_sector,
                        jl.inode,
                        f"/Users/{user_entry.name}/AppData/Roaming/Microsoft/Windows/Recent/{jl_subdir}/{jl.name}",
                        jumplist_dir / f"{username}_{_safe_filename(jl.name)}",
                    )

        # PowerShell ConsoleHost_history.txt
        _, ps_entries = _resolve_dir_inode(
            runner,
            image_path,
            start_sector,
            ["Users", user_entry.name, "AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine"],
        )
        ps_hist = _find_entry(ps_entries, "consolehost_history.txt", require_dir=False)
        if ps_hist:
            _extract_and_record(
                conn,
                runner,
                case_id,
                partition_id,
                image_path,
                start_sector,
                ps_hist.inode,
                f"/Users/{user_entry.name}/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/{ps_hist.name}",
                ps_dir / f"{username}_ConsoleHost_history.txt",
            )

    if hive_dir.exists() and any(hive_dir.iterdir()):
        _log_progress(f"Partition p{partition_id}: parsing Registry hives with RECmd...")
        parser, csvs = run_recmd(runner, hive_dir, parsed_dir / "registry")
        index_windows_csv(runner, partition_id, duckdb_path, "registry_entries", csvs, parser)

        system_hive = hive_dir / "system_SYSTEM"
        if system_hive.is_file():
            _log_progress(f"Partition p{partition_id}: parsing ShimCache with AppCompatCacheParser...")
            parser, shim_csvs = run_appcompatcache_parser(runner, system_hive, parsed_dir / "shimcache")
            index_windows_csv(runner, partition_id, duckdb_path, "shimcache_entries", shim_csvs, parser)

        _log_progress(f"Partition p{partition_id}: parsing ShellBags with SBECmd...")
        parser, sbe_csvs = run_sbecmd(runner, hive_dir, parsed_dir / "shellbags")
        index_windows_csv(runner, partition_id, duckdb_path, "shellbag_entries", sbe_csvs, parser)

    if lnk_dir.exists() and any(lnk_dir.iterdir()):
        _log_progress(f"Partition p{partition_id}: parsing LNK files with LECmd...")
        parser, csvs = run_lecmd(runner, lnk_dir, parsed_dir / "lnk")
        index_windows_csv(runner, partition_id, duckdb_path, "lnk_entries", csvs, parser)

    if jumplist_dir.exists() and any(jumplist_dir.iterdir()):
        _log_progress(f"Partition p{partition_id}: parsing Jump Lists with JLECmd...")
        parser, jl_csvs = run_jlecmd(runner, jumplist_dir, parsed_dir / "jumplists")
        index_windows_csv(runner, partition_id, duckdb_path, "jumplist_entries", jl_csvs, parser)

    # 5. Extract Amcache.hve
    _, appcompat_dir = _resolve_dir_inode(
        runner, image_path, start_sector, ["Windows", "AppCompat", "Programs"]
    )
    amcache = _find_entry(appcompat_dir, "amcache.hve", require_dir=False)
    if amcache:
        amcache_dest = part_extract_dir / "amcache" / "Amcache.hve"
        if _extract_and_record(
            conn,
            runner,
            case_id,
            partition_id,
            image_path,
            start_sector,
            amcache.inode,
            "/Windows/AppCompat/Programs/Amcache.hve",
            amcache_dest,
        ):
            parser, csvs = run_amcache_parser(runner, amcache_dest, parsed_dir / "amcache")
            index_windows_csv(runner, partition_id, duckdb_path, "amcache_entries", csvs, parser)

    # 6. Extract Windows Event Logs (.evtx)
    evtx_dir = part_extract_dir / "evtx"
    _, logs_entries = _resolve_dir_inode(
        runner, image_path, start_sector, ["Windows", "System32", "winevt", "Logs"]
    )
    for position, entry in enumerate(logs_entries, 1):
        if position == 1 or position % 25 == 0:
            _log_progress(f"Partition p{partition_id}: event log directory entry {position}/{len(logs_entries)}")
        if not entry.deleted and not entry.is_dir and entry.name.lower().endswith(".evtx"):
            _extract_and_record(
                conn,
                runner,
                case_id,
                partition_id,
                image_path,
                start_sector,
                entry.inode,
                f"/Windows/System32/winevt/Logs/{entry.name}",
                evtx_dir / _safe_filename(entry.name),
            )
    if evtx_dir.exists() and any(evtx_dir.iterdir()):
        _log_progress(f"Partition p{partition_id}: parsing Event Logs with EvtxECmd...")
        parser, csvs = run_evtxecmd(runner, evtx_dir, parsed_dir / "evtx")
        index_windows_csv(runner, partition_id, duckdb_path, "evtx_records", csvs, parser)

    _, inf = _resolve_dir_inode(runner, image_path, start_sector, ["Windows", "INF"])
    sections = []
    for entry in inf:
        if entry.deleted or entry.is_dir or not re.fullmatch(
            r"setupapi\.dev(?:\.\d{8}_\d{6})?\.log", entry.name, re.I
        ):
            continue
        source = part_extract_dir / "setupapi" / entry.name
        if _extract_and_record(
            conn, runner, case_id, partition_id, image_path, start_sector, entry.inode,
            f"/Windows/INF/{entry.name}", source,
        ):
            output = parsed_dir / "setupapi" / (entry.name + ".csv")
            setupapi_usb_sections(source, output)
            sections.append(output)
    if sections:
        index_windows_csv(runner, partition_id, duckdb_path, "setupapi_usb_sections", sections)

    # 7. Extract Prefetch (.pf)
    pf_dir = part_extract_dir / "prefetch"
    _, pf_entries = _resolve_dir_inode(
        runner, image_path, start_sector, ["Windows", "Prefetch"]
    )
    for position, entry in enumerate(pf_entries, 1):
        if position == 1 or position % 25 == 0:
            _log_progress(f"Partition p{partition_id}: prefetch directory entry {position}/{len(pf_entries)}")
        if not entry.deleted and not entry.is_dir and entry.name.lower().endswith(".pf"):
            _extract_and_record(
                conn,
                runner,
                case_id,
                partition_id,
                image_path,
                start_sector,
                entry.inode,
                f"/Windows/Prefetch/{entry.name}",
                pf_dir / _safe_filename(entry.name),
            )
    if pf_dir.exists() and any(pf_dir.iterdir()):
        _log_progress(f"Partition p{partition_id}: parsing Prefetch files with PECmd...")
        parser, csvs = run_pecmd(runner, pf_dir, parsed_dir / "prefetch")
        main_csvs = [p for p in csvs if "timeline" not in p.name.lower()]
        timeline_csvs = [p for p in csvs if "timeline" in p.name.lower()]
        index_windows_csv(runner, partition_id, duckdb_path, "prefetch_entries", main_csvs, parser)
        index_windows_csv(runner, partition_id, duckdb_path, "prefetch_timeline", timeline_csvs, parser)

    # 8. Extract Recycle Bin $I* metadata files
    rb_dir = part_extract_dir / "recycle_bin"
    _, rb_sids = _resolve_dir_inode(runner, image_path, start_sector, ["$Recycle.Bin"])
    for sid_entry in rb_sids:
        if sid_entry.deleted or not sid_entry.is_dir or sid_entry.name in {".", ".."}:
            continue
        _, sid_files = list_directory(runner, image_path, start_sector, inode=sid_entry.inode)
        for rf in sid_files:
            if not rf.deleted and not rf.is_dir and rf.name.startswith("$I"):
                _extract_and_record(
                    conn,
                    runner,
                    case_id,
                    partition_id,
                    image_path,
                    start_sector,
                    rf.inode,
                    f"/$Recycle.Bin/{sid_entry.name}/{rf.name}",
                    rb_dir / f"{_safe_filename(sid_entry.name)}_{_safe_filename(rf.name)}",
                )
    if rb_dir.exists() and any(rb_dir.iterdir()):
        _log_progress(f"Partition p{partition_id}: parsing Recycle Bin with RBCmd...")
        parser, rb_csvs = run_rbcmd(runner, rb_dir, parsed_dir / "recycle_bin")
        index_windows_csv(runner, partition_id, duckdb_path, "recycle_bin_entries", rb_csvs, parser)

def _profile(runner, image_path, part):
    if part.fs_type not in SUPPORTED_FS:
        return "unsupported", f"No indexer for {part.fs_type}"
    if part.fs_type != "NTFS":
        return "storage", "Windows parsing skipped"
    _, entries = _resolve_dir_inode(
        runner, image_path, part.start_sector, ["Windows", "System32", "config"]
    )
    if all(_find_entry(entries, hive, False) for hive in ("system", "software")):
        return "windows", "SYSTEM and SOFTWARE hives detected"
    return (
        "storage",
        "Windows installation markers not confirmed. Windows parsing skipped",
    )


def _index_partition(conn, runner, case_id, part, image_path, case_dir):
    eid = runner.evidence_id
    cursor = conn.execute(
        """
        INSERT INTO partitions (case_id,evidence_id,slot,start_sector,byte_offset,length_sectors,fs_type,description)
        VALUES (?,?,?,?,?,?,?,?)""",
        (
            case_id,
            eid,
            part.slot,
            part.start_sector,
            part.byte_offset,
            part.length_sectors,
            part.fs_type,
            part.description,
        ),
    )
    pid = cursor.lastrowid
    conn.commit()
    runner.intake_partition_id = pid
    profile, detail = _profile(runner, image_path, part)
    if part.slot == "unlisted":
        detail = f"{part.description}. {detail}"
    _log_progress(f"{eid} p{pid} ({part.fs_type}) · {profile} · {detail}")
    complete = profile != "unsupported"
    if complete:
        record_volume(runner, image_path, part, pid)
        folder = case_dir / "parsed" / f"p{pid}"
        body = folder / "bodyfile.txt"
        csv_path = folder / "filesystem_entries.csv"
        db = case_dir / "artifacts.duckdb"
        result = list_bodyfile(runner, image_path, part.start_sector, body)
        info = dict(
            partition=pid,
            table="filesystem_entries",
            parser_audit_id=result.audit_id,
            parser_exit=result.exit_code,
            files=[str(csv_path)],
        )
        if result.exit_code or not body.is_file():
            info["error"] = "Filesystem listing failed"
            detail += f". Filesystem listing failed (audit #{result.audit_id})"
            complete = False
        else:
            expected = bodyfile_to_csv(body, csv_path, pid)
            check_space(case_dir)
            count = ingest_csv_to_duckdb(
                db,
                "filesystem_entries",
                [csv_path],
                append=True,
                import_info=info,
                evidence_id=eid,
                partition_id=pid,
                types_override={
                    "inode": "VARCHAR",
                    "name": "VARCHAR",
                    "mode": "VARCHAR",
                    "size_bytes": "BIGINT",
                    "partition_id": "BIGINT",
                    **{
                        k: "VARCHAR"
                        for k in ("atime_utc", "mtime_utc", "ctime_utc", "crtime_utc")
                    },
                },
            )
            info["rows"] = count
            detail += f". {count} filesystem records indexed"
            if not count or count != expected:
                complete = False
                detail += ". Empty or incomplete listing"
                info["error"] = "Empty or incomplete listing"
        runner.record_custom(
            "index_csv",
            f"index_csv p{pid} filesystem_entries",
            info,
            int("error" in info),
            detail.encode(),
            0,
        )
    conn.execute(
        "UPDATE partitions SET profile=?, diagnostic=? WHERE id=?",
        (profile, detail, pid),
    )
    conn.commit()
    if complete:

        def extract(inode, original, dest):
            return _extract_and_record(
                conn,
                runner,
                case_id,
                pid,
                image_path,
                part.start_sector,
                inode,
                original,
                dest,
            )

        if profile == "windows" and not index_tasks(runner, db, pid, case_dir, extract):
            complete = False
            detail += ". Task definition coverage incomplete"
            conn.execute("UPDATE partitions SET diagnostic=? WHERE id=?", (detail,pid))
            conn.commit()
        if not index_applications(
            runner,
            db,
            pid,
            case_dir,
            image_path,
            part.start_sector,
            extract,
            _log_progress,
        ):
            complete = False
            detail += ". Review application_sources for skipped stores or parser errors"
            conn.execute("UPDATE partitions SET diagnostic=? WHERE id=?", (detail, pid))
            conn.commit()
    if profile == "windows":
        _process_ntfs_partition(
            conn, runner, case_id, pid, part, image_path, case_dir, db
        )
    return complete


def run_intake(
    image_path: Path,
    case_dir: Path,
    case_name: str,
    *,
    host_path=None,
    add=False,
    label="",
    notes="",
    acquired_at="",
    deep_scan=False,
) -> dict:
    """Register a new source before indexing. Never reuse a previous source's partitions."""
    if not image_path.is_file():
        raise FileNotFoundError(f"Disk image not found: {image_path}")
    host_path = host_path or str(image_path.resolve())
    sqlite_path = case_dir / "case.sqlite"
    if add and not sqlite_path.exists():
        raise ValueError("Case does not exist")
    case_dir.mkdir(parents=True, exist_ok=True)
    check_space(case_dir)
    with closing(init_case_db(sqlite_path)) as conn, ExitStack() as recovery:
        conn.execute("BEGIN IMMEDIATE")
        case = conn.execute("SELECT * FROM cases").fetchone()
        if bool(case) != add:
            raise ValueError(
                "Choose Add evidence for an existing case or create a new case"
            )
        if case and (case["name"] != case_name or case["status"] == "ingesting"):
            raise ValueError("Wrong case or intake already in progress")
        if (
            conn.execute(
                "SELECT 1 FROM sqlite_master WHERE name='investigation'"
            ).fetchone()
            and conn.execute("SELECT 1 FROM investigation").fetchone()
        ):
            raise ValueError("Finish the investigation before adding evidence")
        if conn.execute(
            "SELECT 1 FROM evidence WHERE host_path=? AND status!='failed'",
            (host_path,),
        ).fetchone():
            raise ValueError("This image path is already registered")
        case_id = case["id"] if case else str(uuid.uuid4())
        now = utc_now_iso()
        if case:
            conn.execute("UPDATE cases SET status='ingesting'")
        else:
            conn.execute(
                "INSERT INTO cases VALUES (?,?,?,'ingesting')",
                (case_id, case_name, now),
            )
        eid = "E%03d" % (
            1 + conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
        )
        initial = image_path.stat()
        fmt = image_path.suffix[1:].upper() or "unknown"
        conn.execute(
            """INSERT INTO evidence
            (evidence_id,case_id,label,notes,acquired_at,host_path,format,image_path,image_sha256,image_size_bytes,created_at_utc,status)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,'ingesting')""",
            (
                eid,
                case_id,
                label.strip() or image_path.name,
                notes,
                acquired_at,
                host_path,
                fmt,
                str(image_path),
                "",
                initial.st_size,
                now,
            ),
        )

        def check_original():
            current = image_path.stat()
            if not os.path.samestat(initial, current) or (
                initial.st_mtime_ns, initial.st_size, initial.st_ctime_ns
            ) != (current.st_mtime_ns, current.st_size, current.st_ctime_ns):
                raise ValueError("Image changed during intake")

        conn.execute("""CREATE TABLE IF NOT EXISTS source_metadata (
            evidence_id TEXT PRIMARY KEY, mtime_ns TEXT NOT NULL)""")
        if "ctime_ns" not in {r["name"] for r in conn.execute("PRAGMA table_info(source_metadata)")}:
            conn.execute("ALTER TABLE source_metadata ADD COLUMN ctime_ns TEXT")
        # Docker may expose a different change time than the host filesystem.
        ctime = os.environ.get("DFHARNESS_HOST_CTIME_NS")
        if not ctime and host_path == str(image_path.resolve()):
            ctime = str(initial.st_ctime_ns)
        conn.execute(
            "INSERT INTO source_metadata(evidence_id,mtime_ns,ctime_ns) VALUES (?,?,?)",
            (eid, str(initial.st_mtime_ns), ctime),
        )
        job = os.environ.get("DFHARNESS_INTAKE_JOB")
        if job:
            job = str(uuid.UUID(job))
            conn.execute(
                "CREATE TABLE IF NOT EXISTS intake_jobs (job_id TEXT PRIMARY KEY, evidence_id TEXT UNIQUE)"
            )
            if "failure" not in {r["name"] for r in conn.execute("PRAGMA table_info(intake_jobs)")}:
                conn.execute("ALTER TABLE intake_jobs ADD COLUMN failure TEXT")
            conn.execute("INSERT INTO intake_jobs(job_id,evidence_id) VALUES (?,?)", (job, eid))
            # Persist segment provenance before processing, even if the API restarts.
            manifest = case_dir / f".segments-{job}"
            if manifest.exists():
                conn.execute("""CREATE TABLE IF NOT EXISTS evidence_segments (
                    evidence_id TEXT, position INTEGER, name TEXT, mounted TEXT, size INTEGER,
                    mtime_ns TEXT, PRIMARY KEY(evidence_id,position))""")
                conn.executemany(
                    "INSERT INTO evidence_segments VALUES (?,?,?,?,?,?)",
                    [
                        (eid, i, s["name"], s["mounted"], s["size"], s["mtime_ns"])
                        for i, s in enumerate(json.loads(manifest.read_text()), 1)
                    ],
                )
        signal = recovery.enter_context(StorageSignal(case_dir, job, eid)) if job else None
        conn.commit()
        runner = AuditedRunner(conn, case_id, evidence_id=eid)
        runner.intake_dir = case_dir
        if job:
            runner.cancel_file = case_dir / f".stop-{job}"
        status, diagnostic = "failed", ""
        failure = None
        try:
            runner.check_cancelled()
            _log_progress(f"{eid} Computing SHA-256 of {image_path.name}...")
            digest = sha256_file(image_path)
            check_original()
            conn.execute(
                "UPDATE evidence SET image_sha256=? WHERE evidence_id=?", (digest, eid)
            )
            conn.commit()
            parts = discover_partitions(runner, image_path, deep_scan=deep_scan, progress=_log_progress)
            indexed = [
                _index_partition(conn, runner, case_id, p, image_path, case_dir)
                for p in parts
            ]
            runner.check_cancelled()
            check_space(case_dir)
            check_original()
            errors = conn.execute(
                """SELECT COUNT(*) FROM audit_log WHERE evidence_id=? AND exit_code!=0
                AND tool_name!='mmls'""",
                (eid,),
            ).fetchone()[0]
            status = "ready" if indexed and all(indexed) and not errors else "partial"
            if not parts:
                diagnostic = "No readable volumes detected. Unsupported, encrypted or damaged image possible."
            elif errors:
                tools = conn.execute(
                    "SELECT DISTINCT tool_name FROM audit_log WHERE evidence_id=? AND exit_code!=0 AND tool_name!='mmls' ORDER BY tool_name",
                    (eid,),
                )
                diagnostic = f"{errors} command errors ({', '.join(row[0] for row in tools)}). Review the audit log."
            elif not all(indexed):
                diagnostic = "One or more volumes were not fully indexed"
        except Exception as exc:
            if signal and storage_failure(exc):
                signal.record()
            conn.rollback()
            diagnostic = str(exc) or type(exc).__name__
            if storage_failure(exc) and FULL_MESSAGE not in diagnostic:
                diagnostic = f"{FULL_MESSAGE} {diagnostic}"
            _log_progress(f"{eid} {diagnostic}")
            failure = diagnostic
            # Once indexing has begun, retain the partial source and prevent
            # accidental double-counting through a second import of this path.
            if conn.execute("SELECT 1 FROM partitions WHERE evidence_id=?", (eid,)).fetchone():
                status = "partial"
            raise
        finally:
            # Persist all three states together. If SQLite itself is full, leave
            # registration intact for reconciliation once space is available.
            with conn:
                if job and failure:
                    conn.execute(
                        "UPDATE intake_jobs SET failure=? WHERE job_id=?", (failure, job)
                    )
                conn.execute(
                    "UPDATE evidence SET status=?, diagnostic=? WHERE evidence_id=?",
                    (status, diagnostic, eid),
                )
                conn.execute("""UPDATE cases SET status=CASE WHEN EXISTS
                    (SELECT 1 FROM evidence WHERE status!='ready') THEN 'partial' ELSE 'ready' END""")
            if signal:
                signal.committed()
        _log_progress(f"{eid} {status}. {diagnostic}")
        return dict(
            case_name=case_name,
            **dict(
                conn.execute(
                    "SELECT * FROM evidence WHERE evidence_id=?", (eid,)
                ).fetchone()
            ),
            partitions=[
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM partitions WHERE evidence_id=?", (eid,)
                )
            ],
            artifact_tables=list_duckdb_tables(case_dir / "artifacts.duckdb"),
            extracted_files_count=conn.execute(
                "SELECT COUNT(*) FROM extracted_files"
            ).fetchone()[0],
            audit_log_count=conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[
                0
            ],
        )
