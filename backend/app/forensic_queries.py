"""Pre-scripted read-only DuckDB forensic queries for high-leverage agent tools."""

from __future__ import annotations

import datetime as dt
import decimal
from typing import Any

import duckdb

CATEGORY_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "images": (
        ".jpg",
        ".jpeg",
        ".jpe",
        ".jfif",
        ".png",
        ".gif",
        ".webp",
        ".avif",
        ".heic",
        ".heif",
        ".bmp",
        ".tif",
        ".tiff",
    ),
    "archives": (".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".iso", ".cab"),
    "documents": (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".odt", ".csv"),
    "executables": (".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".dll"),
    "torrents": (".torrent", ".part", ".bc!", ".!qb", ".!ut"),
    "databases": (".db", ".sqlite", ".sqlite3", ".mdb", ".accdb", ".edb"),
}

_APP_ARTIFACT_EXTENSIONS: tuple[str, ...] = (
    ".log",
    ".txt",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".json",
    ".ini",
    ".conf",
    ".cfg",
    ".xml",
    ".csv",
    ".dat",
    ".pst",
    ".ost",
    ".mbox",
    ".eml",
)


def serialize_value(val: Any) -> Any:
    """Convert DuckDB cell values into JSON-serializable primitives."""
    if isinstance(val, (dt.datetime, dt.date, dt.time)):
        return val.isoformat()
    if isinstance(val, decimal.Decimal):
        return float(val)
    if isinstance(val, (bytes, bytearray)):
        return val.hex()
    return val


def _get_tables(d_conn: duckdb.DuckDBPyConnection) -> set[str]:
    return {
        r[0]
        for r in d_conn.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'"
        ).fetchall()
    }


def _get_columns(d_conn: duckdb.DuckDBPyConnection, table_name: str) -> set[str]:
    return {r[0] for r in d_conn.execute(f"DESCRIBE {table_name}").fetchall()}


def _fetch_dicts(
    d_conn: duckdb.DuckDBPyConnection,
    sql: str,
    params: list[Any] | tuple[Any, ...] = (),
) -> list[dict[str, Any]]:
    cursor = d_conn.execute(sql, list(params))
    cols = [desc[0] for desc in (cursor.description or [])]
    return [
        {col: serialize_value(val) for col, val in zip(cols, row)}
        for row in cursor.fetchall()
    ]


def _safe_fetch_dicts(
    d_conn: duckdb.DuckDBPyConnection,
    sql: str,
    params: list[Any] | tuple[Any, ...] = (),
) -> list[dict[str, Any]]:
    try:
        return _fetch_dicts(d_conn, sql, params)
    except duckdb.Error:
        return []


def _parse_utc_iso(value: str, param_name: str) -> dt.datetime:
    text = value.strip()
    if not text:
        raise ValueError(f"{param_name} cannot be empty")
    normalized = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = dt.datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"Invalid UTC timestamp for {param_name}: {value!r}") from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _select_existing_cols(
    cols: set[str],
    candidates: list[tuple[str, str]],
) -> str:
    """Build a SELECT column list using existing columns or fallback expressions."""
    parts: list[str] = []
    for col_name, fallback_expr in candidates:
        parts.append(col_name if col_name in cols else f"{fallback_expr} AS {col_name}")
    return ", ".join(parts)


def run_find_app_artifacts(
    d_conn: duckdb.DuckDBPyConnection,
    app_name: str,
    limit: int = 50,
) -> dict[str, Any]:
    """Locate logs, databases, folders, Prefetch, Registry, and EVTX rows for an app."""
    cleaned = app_name.strip()
    if not cleaned:
        raise ValueError("app_name cannot be empty")
    if limit < 1 or limit > 200:
        raise ValueError("limit must be between 1 and 200")

    needle = f"%{cleaned.lower()}%"
    tables = _get_tables(d_conn)

    artifact_files: list[dict[str, Any]] = []
    folders: list[dict[str, Any]] = []
    prefetch: list[dict[str, Any]] = []
    registry: list[dict[str, Any]] = []
    evtx: list[dict[str, Any]] = []

    if "mft_entries" in tables:
        mft_cols = _get_columns(d_conn, "mft_entries")
        select_cols = _select_existing_cols(
            mft_cols,
            [
                ("EntryNumber", "NULL"),
                ("SequenceNumber", "NULL"),
                ("ParentPath", "NULL"),
                ("FileName", "NULL"),
                ("Extension", "NULL"),
                ("FileSize", "NULL"),
                ("Created0x10", "NULL"),
                ("LastModified0x10", "NULL"),
            ],
        )
        ext_placeholders = ", ".join("?" for _ in _APP_ARTIFACT_EXTENSIONS)
        if "Extension" in mft_cols:
            ext_cond = f"LOWER(COALESCE(Extension, '')) IN ({ext_placeholders})"
            ext_params: list[Any] = list(_APP_ARTIFACT_EXTENSIONS)
        else:
            like_parts = " OR ".join("LOWER(FileName) LIKE ?" for _ in _APP_ARTIFACT_EXTENSIONS)
            ext_cond = f"({like_parts})"
            ext_params = [f"%{ext}" for ext in _APP_ARTIFACT_EXTENSIONS]

        is_dir_cond = "COALESCE(IsDirectory, false) = false" if "IsDirectory" in mft_cols else "1=1"
        order_col = "LastModified0x10 DESC NULLS LAST" if "LastModified0x10" in mft_cols else "FileName ASC"
        artifact_files = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {select_cols}
            FROM mft_entries
            WHERE {is_dir_cond}
              AND (LOWER(ParentPath) LIKE ? OR LOWER(FileName) LIKE ?)
              AND {ext_cond}
              AND LOWER(ParentPath) NOT LIKE '%\\cache%'
              AND LOWER(ParentPath) NOT LIKE '%\\code cache%'
              AND LOWER(ParentPath) NOT LIKE '%\\gpucache%'
            ORDER BY {order_col}
            LIMIT ?
            """,
            [needle, needle, *ext_params, limit],
        )
        folders = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT ParentPath, COUNT(*) AS file_count
            FROM mft_entries
            WHERE {is_dir_cond}
              AND LOWER(ParentPath) LIKE ?
            GROUP BY ParentPath
            ORDER BY file_count DESC, ParentPath ASC
            LIMIT 30
            """,
            [needle],
        )

    if "prefetch_entries" in tables:
        pf_cols = _get_columns(d_conn, "prefetch_entries")
        pf_select = _select_existing_cols(
            pf_cols,
            [
                ("ExecutableName", "NULL"),
                ("FullPath", "NULL"),
                ("RunCount", "NULL"),
                ("LastRun", "NULL"),
            ],
        )
        full_cond = "OR LOWER(COALESCE(FullPath, '')) LIKE ?" if "FullPath" in pf_cols else ""
        pf_params = [needle, needle, limit] if full_cond else [needle, limit]
        order_pf = "LastRun DESC NULLS LAST" if "LastRun" in pf_cols else "ExecutableName ASC"
        prefetch = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {pf_select}
            FROM prefetch_entries
            WHERE LOWER(ExecutableName) LIKE ? {full_cond}
            ORDER BY {order_pf}
            LIMIT ?
            """,
            pf_params,
        )

    if "registry_entries" in tables:
        reg_cols = _get_columns(d_conn, "registry_entries")
        reg_select = _select_existing_cols(
            reg_cols,
            [
                ("HiveType", "NULL"),
                ("Category", "NULL"),
                ("KeyPath", "NULL"),
                ("ValueName", "NULL"),
                ("ValueData", "NULL"),
                ("LastWriteTimestamp", "NULL"),
            ],
        )
        order_reg = "LastWriteTimestamp DESC NULLS LAST" if "LastWriteTimestamp" in reg_cols else "KeyPath ASC"
        registry = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {reg_select}
            FROM registry_entries
            WHERE LOWER(KeyPath) LIKE ?
               OR LOWER(COALESCE(ValueName, '')) LIKE ?
               OR LOWER(COALESCE(ValueData, '')) LIKE ?
            ORDER BY {order_reg}
            LIMIT ?
            """,
            [needle, needle, needle, limit],
        )

    if "evtx_records" in tables:
        evtx_cols = _get_columns(d_conn, "evtx_records")
        evtx_select = _select_existing_cols(
            evtx_cols,
            [
                ("EventRecordId", "NULL"),
                ("TimeCreated", "NULL"),
                ("EventId", "NULL"),
                ("Provider", "NULL"),
                ("Channel", "NULL"),
                ("ExecutableInfo", "NULL"),
                ("PayloadData1", "NULL"),
                ("MapDescription", "NULL"),
            ],
        )
        match_cols = [c for c in ("Provider", "ExecutableInfo", "PayloadData1", "Payload") if c in evtx_cols]
        if match_cols:
            where_evtx = " OR ".join(f"LOWER(COALESCE({c}, '')) LIKE ?" for c in match_cols)
            evtx_params = [needle] * len(match_cols) + [limit]
            order_evtx = "TimeCreated DESC NULLS LAST" if "TimeCreated" in evtx_cols else "EventId ASC"
            evtx = _safe_fetch_dicts(
                d_conn,
                f"""
                SELECT {evtx_select}
                FROM evtx_records
                WHERE {where_evtx}
                ORDER BY {order_evtx}
                LIMIT ?
                """,
                evtx_params,
            )

    indexed = {}
    for table, keys in (
        ("application_sources", ["source_path"]),
        ("application_databases", ["source_path", "table_name"]),
        ("windows_activity", ["app_id"]),
        ("srum_app_usage", ["ExeInfo"]),
        ("srum_app_timeline", ["ExeInfo"]),
    ):
        if table in tables and set(keys) <= _get_columns(d_conn, table):
            predicate = " OR ".join(
                f"contains(lower(CAST({key} AS VARCHAR)),lower(?))" for key in keys
            )
            indexed[table] = _fetch_dicts(
                d_conn,
                f"SELECT * FROM {table} WHERE {predicate} LIMIT ?",
                [cleaned] * len(keys) + [limit],
            )
    return {
        **indexed,
        "app_name": cleaned,
        "artifact_files": artifact_files,
        "folders": folders,
        "prefetch": prefetch,
        "registry": registry,
        "evtx": evtx,
    }


def run_correlate_time_window(
    d_conn: duckdb.DuckDBPyConnection,
    start_utc: str,
    end_utc: str,
    limit_per_source: int = 50,
) -> dict[str, Any]:
    """Query indexed artifact tables across a UTC time window."""
    if limit_per_source < 1 or limit_per_source > 200:
        raise ValueError("limit_per_source must be between 1 and 200")

    start_dt = _parse_utc_iso(start_utc, "start_utc")
    end_dt = _parse_utc_iso(end_utc, "end_utc")
    if start_dt > end_dt:
        raise ValueError("start_utc must be <= end_utc")

    start_naive = start_dt.strftime("%Y-%m-%d %H:%M:%S.%f")
    end_naive = end_dt.strftime("%Y-%m-%d %H:%M:%S.%f")
    start_tz = start_dt.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
    end_tz = end_dt.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")

    tables = _get_tables(d_conn)
    result: dict[str, Any] = {
        "start_utc": start_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "end_utc": end_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "usn_journal": [],
        "mft_entries": [],
        "prefetch_timeline": [],
        "evtx_records": [],
        "lnk_entries": [],
        "jumplist_entries": [],
        "browser_history": [],
        "browser_downloads": [],
    }

    if "usn_journal" in tables:
        usn_cols = _get_columns(d_conn, "usn_journal")
        usn_select = _select_existing_cols(
            usn_cols,
            [
                ("UpdateTimestamp", "NULL"),
                ("ParentPath", "NULL"),
                ("Name", "NULL"),
                ("UpdateReasons", "NULL"),
                ("EntryNumber", "NULL"),
            ],
        )
        result["usn_journal"] = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {usn_select}
            FROM usn_journal
            WHERE TRY_CAST(UpdateTimestamp AS TIMESTAMP)
                  BETWEEN CAST(? AS TIMESTAMP) AND CAST(? AS TIMESTAMP)
            ORDER BY TRY_CAST(UpdateTimestamp AS TIMESTAMP) ASC
            LIMIT ?
            """,
            [start_naive, end_naive, limit_per_source],
        )

    if "mft_entries" in tables:
        mft_cols = _get_columns(d_conn, "mft_entries")
        mft_select = _select_existing_cols(
            mft_cols,
            [
                ("EntryNumber", "NULL"),
                ("SequenceNumber", "NULL"),
                ("ParentPath", "NULL"),
                ("FileName", "NULL"),
                ("FileSize", "NULL"),
                ("Created0x10", "NULL"),
                ("LastModified0x10", "NULL"),
            ],
        )
        is_dir_cond = "COALESCE(IsDirectory, false) = false" if "IsDirectory" in mft_cols else "1=1"
        result["mft_entries"] = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {mft_select}
            FROM mft_entries
            WHERE {is_dir_cond}
              AND (
                    TRY_CAST(Created0x10 AS TIMESTAMP) BETWEEN CAST(? AS TIMESTAMP) AND CAST(? AS TIMESTAMP)
                 OR TRY_CAST(LastModified0x10 AS TIMESTAMP) BETWEEN CAST(? AS TIMESTAMP) AND CAST(? AS TIMESTAMP)
              )
            ORDER BY COALESCE(TRY_CAST(LastModified0x10 AS TIMESTAMP), TRY_CAST(Created0x10 AS TIMESTAMP)) ASC
            LIMIT ?
            """,
            [start_naive, end_naive, start_naive, end_naive, limit_per_source],
        )

    if "prefetch_timeline" in tables:
        result["prefetch_timeline"] = _safe_fetch_dicts(
            d_conn,
            """
            SELECT RunTime, ExecutableName, SourceFilename
            FROM prefetch_timeline
            WHERE TRY_CAST(RunTime AS TIMESTAMP)
                  BETWEEN CAST(? AS TIMESTAMP) AND CAST(? AS TIMESTAMP)
            ORDER BY TRY_CAST(RunTime AS TIMESTAMP) ASC
            LIMIT ?
            """,
            [start_naive, end_naive, limit_per_source],
        )

    if "evtx_records" in tables:
        evtx_cols = _get_columns(d_conn, "evtx_records")
        evtx_select = _select_existing_cols(
            evtx_cols,
            [
                ("EventRecordId", "NULL"),
                ("TimeCreated", "NULL"),
                ("EventId", "NULL"),
                ("Provider", "NULL"),
                ("Channel", "NULL"),
                ("MapDescription", "NULL"),
                ("UserName", "NULL"),
                ("ExecutableInfo", "NULL"),
            ],
        )
        result["evtx_records"] = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {evtx_select}
            FROM evtx_records
            WHERE TRY_CAST(TimeCreated AS TIMESTAMP)
                  BETWEEN CAST(? AS TIMESTAMP) AND CAST(? AS TIMESTAMP)
            ORDER BY TRY_CAST(TimeCreated AS TIMESTAMP) ASC
            LIMIT ?
            """,
            [start_naive, end_naive, limit_per_source],
        )

    if "lnk_entries" in tables:
        lnk_cols = _get_columns(d_conn, "lnk_entries")
        lnk_select = _select_existing_cols(
            lnk_cols,
            [
                ("SourceFile", "NULL"),
                ("LocalPath", "NULL"),
                ("TargetIDAbsolutePath", "NULL"),
                ("DriveType", "NULL"),
                ("VolumeLabel", "NULL"),
                ("TargetModified", "NULL"),
            ],
        )
        if "TargetModified" in lnk_cols:
            result["lnk_entries"] = _safe_fetch_dicts(
                d_conn,
                f"""
                SELECT {lnk_select}
                FROM lnk_entries
                WHERE TRY_CAST(TargetModified AS TIMESTAMP)
                      BETWEEN CAST(? AS TIMESTAMP) AND CAST(? AS TIMESTAMP)
                LIMIT ?
                """,
                [start_naive, end_naive, limit_per_source],
            )

    if "jumplist_entries" in tables:
        jl_cols = _get_columns(d_conn, "jumplist_entries")
        jl_select = _select_existing_cols(
            jl_cols,
            [
                ("AppIdDescription", "NULL"),
                ("LocalPath", "NULL"),
                ("Path", "NULL"),
                ("TargetIDAbsolutePath", "NULL"),
                ("LastModified", "NULL"),
                ("InteractionCount", "NULL"),
            ],
        )
        result["jumplist_entries"] = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {jl_select}
            FROM jumplist_entries
            WHERE TRY_CAST(LastModified AS TIMESTAMP)
                  BETWEEN CAST(? AS TIMESTAMP) AND CAST(? AS TIMESTAMP)
            ORDER BY TRY_CAST(LastModified AS TIMESTAMP) ASC
            LIMIT ?
            """,
            [start_naive, end_naive, limit_per_source],
        )

    # Share event definitions with the workbench. Match any supported
    # timestamp on each record, retaining original fields and source IDs.
    from app.timeline import SOURCES

    for table in (
        "browser_visits",
        "mail_messages",
        "outlook_items",
        "windows_activity",
        "srum_network_usage",
        "srum_network_connections",
        "srum_app_usage",
        "srum_app_timeline",
    ):
        if table not in tables:
            continue
        cols = _get_columns(d_conn, table)
        fields = [field for field in SOURCES[table][0] if field in cols]
        if not fields:
            continue
        matches = " OR ".join(
            f'TRY_CAST("{field}" AS TIMESTAMPTZ) BETWEEN ?::TIMESTAMPTZ AND ?::TIMESTAMPTZ'
            for field in fields
        )
        result[table] = _fetch_dicts(
            d_conn,
            f'SELECT * FROM {table} WHERE {matches} ORDER BY "{fields[0]}" LIMIT ?',
            [start_tz, end_tz] * len(fields) + [limit_per_source],
        )
    if "browser_history" in tables:
        result["browser_history"] = _safe_fetch_dicts(
            d_conn,
            """
            SELECT browser, username, url, title, visit_count, last_visit_utc
            FROM browser_history
            WHERE TRY_CAST(last_visit_utc AS TIMESTAMPTZ)
                  BETWEEN CAST(? AS TIMESTAMPTZ) AND CAST(? AS TIMESTAMPTZ)
            ORDER BY TRY_CAST(last_visit_utc AS TIMESTAMPTZ) ASC
            LIMIT ?
            """,
            [start_tz, end_tz, limit_per_source],
        )

    if "browser_downloads" in tables:
        result["browser_downloads"] = _safe_fetch_dicts(
            d_conn,
            """
            SELECT browser, username, target_path, tab_url, total_bytes, start_time_utc, end_time_utc
            FROM browser_downloads
            WHERE TRY_CAST(start_time_utc AS TIMESTAMPTZ)
                  BETWEEN CAST(? AS TIMESTAMPTZ) AND CAST(? AS TIMESTAMPTZ)
            ORDER BY TRY_CAST(start_time_utc AS TIMESTAMPTZ) ASC
            LIMIT ?
            """,
            [start_tz, end_tz, limit_per_source],
        )

    return result


def run_find_files_by_category(
    d_conn: duckdb.DuckDBPyConnection,
    category: str,
    exclude_system_paths: bool = False,
    max_folders: int = 100,
) -> dict[str, Any]:
    """Group MFT files of a given category by ParentPath across the volume."""
    cat_key = category.strip().lower()
    if cat_key not in CATEGORY_EXTENSIONS:
        raise ValueError(
            f"Unsupported category {category!r}; choose one of: {', '.join(sorted(CATEGORY_EXTENSIONS))}"
        )
    if max_folders < 1 or max_folders > 500:
        raise ValueError("max_folders must be between 1 and 500")

    exts = CATEGORY_EXTENSIONS[cat_key]
    tables = _get_tables(d_conn)
    folders: list[dict[str, Any]] = []
    total_folders = 0
    total_files = 0

    if "mft_entries" in tables:
        mft_cols = _get_columns(d_conn, "mft_entries")
        if "Extension" in mft_cols:
            placeholders = ", ".join("?" for _ in exts)
            ext_cond = f"LOWER(COALESCE(Extension, '')) IN ({placeholders})"
            ext_params: list[Any] = list(exts)
        else:
            like_parts = " OR ".join("LOWER(FileName) LIKE ?" for _ in exts)
            ext_cond = f"({like_parts})"
            ext_params = [f"%{ext}" for ext in exts]

        is_dir_cond = "COALESCE(IsDirectory, false) = false" if "IsDirectory" in mft_cols else "1=1"
        sys_cond = ""
        if exclude_system_paths:
            sys_cond = (
                " AND NOT STARTS_WITH(LOWER(ParentPath), '.\\windows\\winsxs')"
                " AND NOT STARTS_WITH(LOWER(ParentPath), '.\\windows\\system32')"
            )

        where_sql = f"{is_dir_cond} AND {ext_cond}{sys_cond}"
        totals = d_conn.execute(
            f"SELECT COUNT(DISTINCT ParentPath), COUNT(*) FROM mft_entries WHERE {where_sql}",
            ext_params,
        ).fetchone()
        total_folders = int(totals[0] or 0)
        total_files = int(totals[1] or 0)

        size_expr = "SUM(COALESCE(FileSize, 0))" if "FileSize" in mft_cols else "NULL"
        created_expr = "MIN(Created0x10)" if "Created0x10" in mft_cols else "NULL"
        modified_expr = "MAX(LastModified0x10)" if "LastModified0x10" in mft_cols else "NULL"

        folders = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT
                ParentPath AS parent_path,
                COUNT(*) AS file_count,
                {size_expr} AS total_bytes,
                {created_expr} AS earliest_created,
                {modified_expr} AS latest_modified
            FROM mft_entries
            WHERE {where_sql}
            GROUP BY ParentPath
            ORDER BY file_count DESC, ParentPath ASC
            LIMIT ?
            """,
            [*ext_params, max_folders],
        )

    return {
        "category": cat_key,
        "extensions": list(exts),
        "exclude_system_paths": exclude_system_paths,
        "total_folders": total_folders,
        "total_files": total_files,
        "truncated": total_folders > max_folders,
        "folders": folders,
    }


def _removable_drive_where(cols: set[str]) -> str:
    clauses: list[str] = []
    if "DriveType" in cols:
        clauses.append("LOWER(COALESCE(DriveType, '')) LIKE '%removable%'")
    for path_col in ("LocalPath", "Path", "TargetIDAbsolutePath"):
        if path_col in cols:
            clauses.append(
                f"({path_col} IS NOT NULL AND LENGTH({path_col}) >= 2 "
                f"AND SUBSTR({path_col}, 2, 1) = ':' AND UPPER(SUBSTR({path_col}, 1, 1)) <> 'C')"
            )
    return " OR ".join(clauses) if clauses else "1=0"


def run_get_usb_history(
    d_conn: duckdb.DuckDBPyConnection,
    limit: int = 50,
) -> dict[str, Any]:
    """Consolidate USB device Registry keys, removable LNK/Jump List entries, and setupapi log locations."""
    if limit < 1 or limit > 200:
        raise ValueError("limit must be between 1 and 200")

    tables = _get_tables(d_conn)
    usbstor: list[dict[str, Any]] = []
    mounted_devices: list[dict[str, Any]] = []
    removable_lnk_files: list[dict[str, Any]] = []
    removable_jumplists: list[dict[str, Any]] = []
    setupapi_logs: list[dict[str, Any]] = []

    if "registry_entries" in tables:
        reg_cols = _get_columns(d_conn, "registry_entries")
        reg_select = _select_existing_cols(
            reg_cols,
            [
                ("evidence_id", "NULL"),
                ("partition_id", "NULL"),
                ("HiveType", "NULL"),
                ("KeyPath", "NULL"),
                ("ValueName", "NULL"),
                ("ValueData", "NULL"),
                ("LastWriteTimestamp", "NULL"),
            ],
        )
        order_reg = "LastWriteTimestamp DESC NULLS LAST" if "LastWriteTimestamp" in reg_cols else "KeyPath ASC"
        usbstor = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {reg_select}
            FROM registry_entries
            WHERE LOWER(KeyPath) LIKE '%usbstor%'
            ORDER BY {order_reg}
            LIMIT ?
            """,
            [limit],
        )
        mounted_devices = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {reg_select}
            FROM registry_entries
            WHERE LOWER(KeyPath) LIKE '%mounteddevices%'
               OR LOWER(KeyPath) LIKE '%mountpoints2%'
            ORDER BY {order_reg}
            LIMIT ?
            """,
            [limit],
        )

    if "lnk_entries" in tables:
        lnk_cols = _get_columns(d_conn, "lnk_entries")
        lnk_select = _select_existing_cols(
            lnk_cols,
            [
                ("evidence_id", "NULL"),
                ("partition_id", "NULL"),
                ("SourceFile", "NULL"),
                ("LocalPath", "NULL"),
                ("TargetIDAbsolutePath", "NULL"),
                ("DriveType", "NULL"),
                ("VolumeLabel", "NULL"),
                ("VolumeSerialNumber", "NULL"),
                ("TargetModified", "NULL"),
            ],
        )
        where_lnk = _removable_drive_where(lnk_cols)
        order_lnk = "TargetModified DESC NULLS LAST" if "TargetModified" in lnk_cols else "SourceFile ASC"
        removable_lnk_files = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {lnk_select}
            FROM lnk_entries
            WHERE {where_lnk}
            ORDER BY {order_lnk}
            LIMIT ?
            """,
            [limit],
        )

    if "jumplist_entries" in tables:
        jl_cols = _get_columns(d_conn, "jumplist_entries")
        jl_select = _select_existing_cols(
            jl_cols,
            [
                ("evidence_id", "NULL"),
                ("partition_id", "NULL"),
                ("AppIdDescription", "NULL"),
                ("LocalPath", "NULL"),
                ("Path", "NULL"),
                ("TargetIDAbsolutePath", "NULL"),
                ("DriveType", "NULL"),
                ("VolumeLabel", "NULL"),
                ("LastModified", "NULL"),
                ("InteractionCount", "NULL"),
            ],
        )
        where_jl = _removable_drive_where(jl_cols)
        order_jl = "LastModified DESC NULLS LAST" if "LastModified" in jl_cols else "AppIdDescription ASC"
        removable_jumplists = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {jl_select}
            FROM jumplist_entries
            WHERE {where_jl}
            ORDER BY {order_jl}
            LIMIT ?
            """,
            [limit],
        )

    if "mft_entries" in tables:
        mft_cols = _get_columns(d_conn, "mft_entries")
        mft_select = _select_existing_cols(
            mft_cols,
            [
                ("evidence_id", "NULL"),
                ("partition_id", "NULL"),
                ("EntryNumber", "NULL"),
                ("SequenceNumber", "NULL"),
                ("ParentPath", "NULL"),
                ("FileName", "NULL"),
                ("FileSize", "NULL"),
                ("LastModified0x10", "NULL"),
            ],
        )
        is_dir_cond = "COALESCE(IsDirectory, false) = false" if "IsDirectory" in mft_cols else "1=1"
        setupapi_logs = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {mft_select}
            FROM mft_entries
            WHERE {is_dir_cond}
              AND LOWER(FileName) LIKE 'setupapi%.log'
            ORDER BY FileName ASC
            LIMIT ?
            """,
            [limit],
        )

    sections = []
    if "setupapi_usb_sections" in tables:
        sections = _fetch_dicts(
            d_conn,
            """
            SELECT evidence_id, partition_id, SourceFile, HeaderLine, EndLine, Section, StartLocal, EndLocal
            FROM setupapi_usb_sections ORDER BY StartLocal DESC LIMIT ?
        """,
            [limit],
        )
    events = []
    if "evtx_records" in tables:
        cols = _get_columns(d_conn, "evtx_records")
        if {"Channel", "EventId", "EventRecordId", "TimeCreated", "Payload"} <= cols:
            source = _select_existing_cols(
                cols,
                [
                    ("evidence_id", "NULL"),
                    ("partition_id", "NULL"),
                    ("SourceFile", "NULL"),
                ],
            )
            events = _fetch_dicts(
                d_conn,
                f"""
                WITH records AS (
                    SELECT {source}, EventRecordId, TimeCreated,
                        try_cast(Payload AS STRUCT(EventData STRUCT(Data STRUCT("@Name" VARCHAR, "#text" VARCHAR)[]))) AS data
                    FROM evtx_records
                    WHERE Channel='Microsoft-Windows-Partition/Diagnostic' AND try_cast(EventId AS INTEGER)=1006
                ), fields AS (
                    SELECT evidence_id, partition_id, SourceFile, EventRecordId, TimeCreated,
                        unnest(data.EventData.Data) AS field
                    FROM records
                )
                SELECT evidence_id, partition_id, SourceFile, EventRecordId, TimeCreated,
                    max(field."#text") FILTER (field."@Name"='SerialNumber') AS SerialNumber,
                    max(field."#text") FILTER (field."@Name"='Model') AS Model,
                    max(field."#text") FILTER (field."@Name"='Capacity') AS Capacity
                FROM fields GROUP BY ALL
                HAVING max(field."#text") FILTER (field."@Name"='BusType')='7'
                ORDER BY TimeCreated DESC LIMIT ?
            """,
                [limit],
            )
    return {
        "setupapi_sections": sections,
        "partition_events": events,
        "interpretation": (
            "Partition event 1006 reports disk state. Zero capacity alone does not prove physical removal. "
            "SetupAPI section end records the end of a processing step and cannot establish disconnect time."
        ),
        "usbstor": usbstor,
        "mounted_devices": mounted_devices,
        "removable_lnk_files": removable_lnk_files,
        "removable_jumplists": removable_jumplists,
        "setupapi_logs": setupapi_logs,
    }


def run_get_network_and_transfer_summary(
    d_conn: duckdb.DuckDBPyConnection,
    limit: int = 50,
) -> dict[str, Any]:
    """Consolidate SRUM network telemetry, Firewall rules, RDP/SMB events, and browser downloads."""
    if limit < 1 or limit > 200:
        raise ValueError("limit must be between 1 and 200")

    tables = _get_tables(d_conn)
    srum_usage: list[dict[str, Any]] = []
    srum_connections: list[dict[str, Any]] = []
    firewall_rules: list[dict[str, Any]] = []
    rdp_and_smb_events: list[dict[str, Any]] = []
    downloads: list[dict[str, Any]] = []

    if "srum_network_usage" in tables:
        srum_cols = _get_columns(d_conn, "srum_network_usage")
        if {"ExeInfo", "BytesSent"}.issubset(srum_cols):
            recvd_expr = (
                "SUM(CAST(BytesRecvd AS BIGINT)) AS total_bytes_recvd"
                if "BytesRecvd" in srum_cols
                else "NULL AS total_bytes_recvd"
            )
            srum_usage = _safe_fetch_dicts(
                d_conn,
                f"""
                SELECT ExeInfo AS exe_info,
                       SUM(CAST(BytesSent AS BIGINT)) AS total_bytes_sent,
                       {recvd_expr}
                FROM srum_network_usage
                GROUP BY ExeInfo
                ORDER BY total_bytes_sent DESC NULLS LAST
                LIMIT ?
                """,
                [limit],
            )

    if "srum_network_connections" in tables:
        srum_connections = _safe_fetch_dicts(
            d_conn,
            "SELECT * FROM srum_network_connections LIMIT ?",
            [limit],
        )

    if "registry_entries" in tables:
        reg_cols = _get_columns(d_conn, "registry_entries")
        reg_select = _select_existing_cols(
            reg_cols,
            [
                ("KeyPath", "NULL"),
                ("ValueName", "NULL"),
                ("ValueData", "NULL"),
                ("LastWriteTimestamp", "NULL"),
            ],
        )
        order_reg = "LastWriteTimestamp DESC NULLS LAST" if "LastWriteTimestamp" in reg_cols else "ValueName ASC"
        firewall_rules = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {reg_select}
            FROM registry_entries
            WHERE LOWER(KeyPath) LIKE '%firewallpolicy%firewallrules%'
            ORDER BY {order_reg}
            LIMIT ?
            """,
            [limit],
        )

    if "evtx_records" in tables:
        evtx_cols = _get_columns(d_conn, "evtx_records")
        evtx_select = _select_existing_cols(
            evtx_cols,
            [
                ("EventRecordId", "NULL"),
                ("TimeCreated", "NULL"),
                ("EventId", "NULL"),
                ("Channel", "NULL"),
                ("UserName", "NULL"),
                ("RemoteHost", "NULL"),
                ("PayloadData1", "NULL"),
                ("MapDescription", "NULL"),
            ],
        )
        order_evtx = "TimeCreated DESC NULLS LAST" if "TimeCreated" in evtx_cols else "EventId ASC"
        rdp_and_smb_events = _safe_fetch_dicts(
            d_conn,
            f"""
            SELECT {evtx_select}
            FROM evtx_records
            WHERE EventId IN (4624, 4625, 1149, 21, 24, 25, 5140, 5145)
            ORDER BY {order_evtx}
            LIMIT ?
            """,
            [limit],
        )

    if "browser_downloads" in tables:
        downloads = _safe_fetch_dicts(
            d_conn,
            """
            SELECT browser, username, target_path, tab_url, total_bytes, start_time_utc
            FROM browser_downloads
            ORDER BY start_time_utc DESC NULLS LAST
            LIMIT ?
            """,
            [limit],
        )

    return {
        "srum_network_usage": srum_usage,
        "srum_network_connections": srum_connections,
        "firewall_rules": firewall_rules,
        "rdp_and_smb_events": rdp_and_smb_events,
        "browser_downloads": downloads,
    }
