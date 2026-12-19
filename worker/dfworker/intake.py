"""Baseline deterministic intake pipeline for disk images."""

from __future__ import annotations

import csv
import datetime as dt
import re
import sqlite3
import sys
import uuid
from contextlib import closing
from functools import partial
from pathlib import Path
from urllib.parse import quote

from dfworker.audit import AuditedRunner, sha256_file, utc_now_iso
from dfworker.db import ingest_csv_to_duckdb, init_case_db, list_duckdb_tables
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
    run_srumecmd,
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


def _webkit_to_iso(webkit_us: int | None) -> str:
    if not webkit_us or webkit_us <= 0:
        return ""
    unix_us = webkit_us - 11644473600000000
    if unix_us <= 0:
        return ""
    try:
        return dt.datetime.fromtimestamp(unix_us / 1_000_000, tz=dt.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except (OverflowError, OSError, ValueError):
        return ""


def _prtime_to_iso(prtime_us: int | None) -> str:
    if not prtime_us or prtime_us <= 0:
        return ""
    try:
        return dt.datetime.fromtimestamp(prtime_us / 1_000_000, tz=dt.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except (OverflowError, OSError, ValueError):
        return ""


def parse_browser_history_db(
    db_path: Path,
    browser: str,
    username: str,
) -> tuple[list[list], list[list]]:
    """Read Chrome/Edge/Brave History or Firefox places.sqlite read-only into row lists."""
    history_rows: list[list] = []
    download_rows: list[list] = []
    if not db_path.is_file():
        return history_rows, download_rows

    uri = f"file:{quote(str(db_path.resolve()))}?mode=ro&immutable=1"
    conn = sqlite3.connect(uri, uri=True)
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if "urls" in tables:
            for url, title, visit_count, typed_count, last_visit in conn.execute(
                "SELECT url, title, visit_count, typed_count, last_visit_time FROM urls"
            ):
                history_rows.append(
                    [
                        browser,
                        username,
                        url or "",
                        title or "",
                        visit_count or 0,
                        typed_count or 0,
                        _webkit_to_iso(last_visit),
                    ]
                )
        if "downloads" in tables:
            cols = {
                row[1]
                for row in conn.execute("PRAGMA table_info(downloads)").fetchall()
            }
            path_col = "target_path" if "target_path" in cols else ("current_path" if "current_path" in cols else "''")
            tab_col = "tab_url" if "tab_url" in cols else "''"
            ref_col = "referrer" if "referrer" in cols else "''"
            total_col = "total_bytes" if "total_bytes" in cols else "0"
            recv_col = "received_bytes" if "received_bytes" in cols else "0"
            start_col = "start_time" if "start_time" in cols else "0"
            end_col = "end_time" if "end_time" in cols else "0"
            for target_path, tab_url, referrer, total_b, recv_b, st, et in conn.execute(
                f"SELECT {path_col}, {tab_col}, {ref_col}, {total_col}, {recv_col}, {start_col}, {end_col} FROM downloads"
            ):
                download_rows.append(
                    [
                        browser,
                        username,
                        target_path or "",
                        tab_url or "",
                        referrer or "",
                        total_b or 0,
                        recv_b or 0,
                        _webkit_to_iso(st),
                        _webkit_to_iso(et),
                    ]
                )
        if "moz_places" in tables:
            for url, title, visit_count, typed, last_visit in conn.execute(
                "SELECT url, title, visit_count, typed, last_visit_date FROM moz_places"
            ):
                history_rows.append(
                    [
                        browser,
                        username,
                        url or "",
                        title or "",
                        visit_count or 0,
                        typed or 0,
                        _prtime_to_iso(last_visit),
                    ]
                )
    except sqlite3.Error:
        pass
    finally:
        conn.close()
    return history_rows, download_rows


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
    return True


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
    ingest = partial(ingest_csv_to_duckdb, evidence_id=runner.evidence_id, partition_id=partition_id)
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
        _, csvs = run_mftecmd(runner, mft_dest, parsed_dir / "mft")
        ingest(duckdb_path, "mft_entries", csvs, append=True)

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
            _, csvs = run_mftecmd(runner, usn_dest, parsed_dir / "usn")
            ingest(duckdb_path, "usn_journal", csvs, append=True)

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
    browser_dir = part_extract_dir / "browsers"
    ps_dir = part_extract_dir / "powershell"
    browser_history_rows: list[list] = []
    browser_download_rows: list[list] = []

    _, users_entries = _resolve_dir_inode(runner, image_path, start_sector, ["Users"])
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

        # Chromium Browser History (Chrome, Edge, Brave)
        for browser_name, rel_segments in (
            ("Chrome", ["Users", user_entry.name, "AppData", "Local", "Google", "Chrome", "User Data", "Default"]),
            ("Edge", ["Users", user_entry.name, "AppData", "Local", "Microsoft", "Edge", "User Data", "Default"]),
            ("Brave", ["Users", user_entry.name, "AppData", "Local", "BraveSoftware", "Brave-Browser", "User Data", "Default"]),
        ):
            _, prof_entries = _resolve_dir_inode(runner, image_path, start_sector, rel_segments)
            hist = _find_entry(prof_entries, "history", require_dir=False)
            if hist:
                dest_db = browser_dir / f"{username}_{browser_name}_History"
                if _extract_and_record(
                    conn,
                    runner,
                    case_id,
                    partition_id,
                    image_path,
                    start_sector,
                    hist.inode,
                    f"/{'/'.join(rel_segments)}/{hist.name}",
                    dest_db,
                ):
                    h_rows, d_rows = parse_browser_history_db(dest_db, browser_name, user_entry.name)
                    browser_history_rows.extend(h_rows)
                    browser_download_rows.extend(d_rows)

        # Firefox places.sqlite across Profiles/*
        _, ff_profiles = _resolve_dir_inode(
            runner,
            image_path,
            start_sector,
            ["Users", user_entry.name, "AppData", "Roaming", "Mozilla", "Firefox", "Profiles"],
        )
        for ff_prof in ff_profiles:
            if ff_prof.deleted or not ff_prof.is_dir or ff_prof.name in {".", ".."}:
                continue
            _, ff_files = list_directory(runner, image_path, start_sector, inode=ff_prof.inode)
            places = _find_entry(ff_files, "places.sqlite", require_dir=False)
            if places:
                dest_db = browser_dir / f"{username}_Firefox_{_safe_filename(ff_prof.name)}_places.sqlite"
                if _extract_and_record(
                    conn,
                    runner,
                    case_id,
                    partition_id,
                    image_path,
                    start_sector,
                    places.inode,
                    f"/Users/{user_entry.name}/AppData/Roaming/Mozilla/Firefox/Profiles/{ff_prof.name}/{places.name}",
                    dest_db,
                ):
                    h_rows, d_rows = parse_browser_history_db(dest_db, "Firefox", user_entry.name)
                    browser_history_rows.extend(h_rows)
                    browser_download_rows.extend(d_rows)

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

    if browser_history_rows:
        bh_csv = parsed_dir / "browsers" / "browser_history.csv"
        bh_csv.parent.mkdir(parents=True, exist_ok=True)
        with bh_csv.open("w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["browser", "username", "url", "title", "visit_count", "typed_count", "last_visit_utc"])
            w.writerows(browser_history_rows)
        ingest(duckdb_path, "browser_history", [bh_csv], append=True)

    if browser_download_rows:
        bd_csv = parsed_dir / "browsers" / "browser_downloads.csv"
        bd_csv.parent.mkdir(parents=True, exist_ok=True)
        with bd_csv.open("w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(
                ["browser", "username", "target_path", "tab_url", "referrer", "total_bytes", "received_bytes", "start_time_utc", "end_time_utc"]
            )
            w.writerows(browser_download_rows)
        ingest(duckdb_path, "browser_downloads", [bd_csv], append=True)

    if hive_dir.exists() and any(hive_dir.iterdir()):
        _log_progress(f"Partition p{partition_id}: parsing Registry hives with RECmd...")
        _, csvs = run_recmd(runner, hive_dir, parsed_dir / "registry")
        ingest(duckdb_path, "registry_entries", csvs, append=True)

        system_hive = hive_dir / "system_SYSTEM"
        if system_hive.is_file():
            _log_progress(f"Partition p{partition_id}: parsing ShimCache with AppCompatCacheParser...")
            _, shim_csvs = run_appcompatcache_parser(runner, system_hive, parsed_dir / "shimcache")
            ingest(duckdb_path, "shimcache_entries", shim_csvs, append=True)

        _log_progress(f"Partition p{partition_id}: parsing ShellBags with SBECmd...")
        _, sbe_csvs = run_sbecmd(runner, hive_dir, parsed_dir / "shellbags")
        ingest(duckdb_path, "shellbag_entries", sbe_csvs, append=True)

    if lnk_dir.exists() and any(lnk_dir.iterdir()):
        _log_progress(f"Partition p{partition_id}: parsing LNK files with LECmd...")
        _, csvs = run_lecmd(runner, lnk_dir, parsed_dir / "lnk")
        ingest(duckdb_path, "lnk_entries", csvs, append=True)

    if jumplist_dir.exists() and any(jumplist_dir.iterdir()):
        _log_progress(f"Partition p{partition_id}: parsing Jump Lists with JLECmd...")
        _, jl_csvs = run_jlecmd(runner, jumplist_dir, parsed_dir / "jumplists")
        ingest(duckdb_path, "jumplist_entries", jl_csvs, append=True)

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
            _, csvs = run_amcache_parser(runner, amcache_dest, parsed_dir / "amcache")
            ingest(duckdb_path, "amcache_entries", csvs, append=True)

    # 6. Extract Windows Event Logs (.evtx)
    evtx_dir = part_extract_dir / "evtx"
    _, logs_entries = _resolve_dir_inode(
        runner, image_path, start_sector, ["Windows", "System32", "winevt", "Logs"]
    )
    for entry in logs_entries:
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
        _, csvs = run_evtxecmd(runner, evtx_dir, parsed_dir / "evtx")
        ingest(duckdb_path, "evtx_records", csvs, append=True)

    # 7. Extract Prefetch (.pf)
    pf_dir = part_extract_dir / "prefetch"
    _, pf_entries = _resolve_dir_inode(
        runner, image_path, start_sector, ["Windows", "Prefetch"]
    )
    for entry in pf_entries:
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
        _, csvs = run_pecmd(runner, pf_dir, parsed_dir / "prefetch")
        main_csvs = [p for p in csvs if "timeline" not in p.name.lower()]
        timeline_csvs = [p for p in csvs if "timeline" in p.name.lower()]
        ingest(duckdb_path, "prefetch_entries", main_csvs, append=True)
        ingest(duckdb_path, "prefetch_timeline", timeline_csvs, append=True)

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
        _, rb_csvs = run_rbcmd(runner, rb_dir, parsed_dir / "recycle_bin")
        ingest(duckdb_path, "recycle_bin_entries", rb_csvs, append=True)

    # 9. Extract SRUM (SRUDB.dat)
    _, sru_entries = _resolve_dir_inode(
        runner, image_path, start_sector, ["Windows", "System32", "sru"]
    )
    srudb = _find_entry(sru_entries, "srudb.dat", require_dir=False)
    if srudb:
        sru_dest = part_extract_dir / "srum" / "SRUDB.dat"
        if _extract_and_record(
            conn,
            runner,
            case_id,
            partition_id,
            image_path,
            start_sector,
            srudb.inode,
            "/Windows/System32/sru/SRUDB.dat",
            sru_dest,
        ):
            _log_progress(f"Partition p{partition_id}: parsing SRUM database with SrumECmd...")
            software_hive = hive_dir / "system_SOFTWARE"
            _, srum_csvs = run_srumecmd(
                runner,
                sru_dest,
                parsed_dir / "srum",
                software_hive=software_hive if software_hive.is_file() else None,
            )
            for csv_file in srum_csvs:
                lname = csv_file.name.lower()
                if "appresourceuse" in lname:
                    ingest(duckdb_path, "srum_app_usage", [csv_file], append=True)
                elif "networkusage" in lname:
                    ingest(duckdb_path, "srum_network_usage", [csv_file], append=True)
                elif "networkconnection" in lname:
                    ingest(duckdb_path, "srum_network_connections", [csv_file], append=True)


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
    profile, detail = _profile(runner, image_path, part)
    if part.slot == "unlisted":
        detail = f"{part.description}. {detail}"
    _log_progress(f"{eid} p{pid} ({part.fs_type}) · {profile} · {detail}")
    complete = profile != "unsupported"
    if complete:
        folder = case_dir / "parsed" / f"p{pid}"
        body = folder / "bodyfile.txt"
        csv_path = folder / "filesystem_entries.csv"
        db = case_dir / "artifacts.duckdb"
        result = list_bodyfile(runner, image_path, part.start_sector, body)
        if result.exit_code or not body.is_file():
            detail += f". Filesystem listing failed (audit #{result.audit_id})"
            complete = False
        else:
            expected = bodyfile_to_csv(body, csv_path, pid)
            count = ingest_csv_to_duckdb(
                db,
                "filesystem_entries",
                [csv_path],
                append=True,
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
            detail += f". {count} filesystem records indexed"
            if not count or count != expected:
                complete = False
                detail += ". Empty or incomplete listing"
    conn.execute(
        "UPDATE partitions SET profile=?, diagnostic=? WHERE id=?",
        (profile, detail, pid),
    )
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
    with closing(init_case_db(sqlite_path)) as conn:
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
                image_path.stat().st_size,
                now,
            ),
        )
        conn.commit()
        runner = AuditedRunner(conn, case_id, evidence_id=eid)
        status, diagnostic = "failed", ""
        try:
            _log_progress(f"{eid} Computing SHA-256 of {image_path.name}...")
            digest = sha256_file(image_path)
            conn.execute(
                "UPDATE evidence SET image_sha256=? WHERE evidence_id=?", (digest, eid)
            )
            conn.commit()
            parts = discover_partitions(runner, image_path, deep_scan=deep_scan, progress=_log_progress)
            indexed = [
                _index_partition(conn, runner, case_id, p, image_path, case_dir)
                for p in parts
            ]
            errors = conn.execute(
                """SELECT COUNT(*) FROM audit_log WHERE evidence_id=? AND exit_code!=0
                AND tool_name!='mmls'""",
                (eid,),
            ).fetchone()[0]
            status = "ready" if indexed and all(indexed) and not errors else "partial"
            if not parts:
                diagnostic = "No readable volumes detected. Unsupported, encrypted or damaged image possible."
            elif errors:
                diagnostic = f"{errors} commands returned errors beyond partition discovery. Review the audit log."
            elif not all(indexed):
                diagnostic = "One or more volumes were not fully indexed"
        except Exception as exc:
            diagnostic = str(exc)
            raise
        finally:
            conn.execute(
                "UPDATE evidence SET status=?, diagnostic=? WHERE evidence_id=?",
                (status, diagnostic, eid),
            )
            conn.execute("""UPDATE cases SET status=CASE WHEN EXISTS
                (SELECT 1 FROM evidence WHERE status!='ready') THEN 'partial' ELSE 'ready' END""")
            conn.commit()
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
