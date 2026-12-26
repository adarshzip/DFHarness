"""SQLite case database and DuckDB artifact storage helpers."""

from __future__ import annotations

import csv
import datetime as dt
import decimal
import re
import sqlite3
from pathlib import Path
from typing import Any

import duckdb

_TABLE_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")

CASE_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    label TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    acquired_at TEXT NOT NULL DEFAULT '',
    host_path TEXT NOT NULL,
    format TEXT NOT NULL,
    diagnostic TEXT NOT NULL DEFAULT '',
    image_path TEXT NOT NULL,
    image_sha256 TEXT NOT NULL,
    image_size_bytes INTEGER NOT NULL,
    created_at_utc TEXT NOT NULL,
    status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS partitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id),
    evidence_id TEXT NOT NULL REFERENCES evidence(evidence_id),
    profile TEXT NOT NULL DEFAULT 'unsupported',
    diagnostic TEXT NOT NULL DEFAULT '',
    slot TEXT NOT NULL,
    start_sector INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL,
    length_sectors INTEGER NOT NULL,
    fs_type TEXT NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id),
    evidence_id TEXT REFERENCES evidence(evidence_id),
    timestamp_utc TEXT NOT NULL,
    initiator TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    command_line TEXT NOT NULL,
    args_json TEXT NOT NULL,
    exit_code INTEGER NOT NULL,
    output_sha256 TEXT NOT NULL,
    output_path TEXT,
    duration_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS directory_attempts (
    id INTEGER PRIMARY KEY,
    partition_id INTEGER NOT NULL REFERENCES partitions(id),
    started TEXT NOT NULL,
    command_json TEXT NOT NULL,
    audit_id INTEGER UNIQUE REFERENCES audit_log(id)
);

CREATE TABLE IF NOT EXISTS extracted_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id),
    partition_id INTEGER REFERENCES partitions(id),
    inode TEXT NOT NULL,
    original_path TEXT NOT NULL,
    local_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    file_type TEXT NOT NULL,
    audit_id INTEGER REFERENCES audit_log(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id),
    title TEXT NOT NULL,
    observation TEXT NOT NULL,
    assessment TEXT NOT NULL,
    status TEXT NOT NULL,
    artifact_ref_json TEXT NOT NULL,
    audit_ids_json TEXT NOT NULL,
    created_by TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL REFERENCES cases(id),
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    tool_calls_json TEXT,
    timestamp_utc TEXT NOT NULL
);
"""


def init_case_db(sqlite_path: Path) -> sqlite3.Connection:
    """Create or open case.sqlite and ensure all schema tables exist."""
    sqlite_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(sqlite_path))
    conn.row_factory = sqlite3.Row
    conn.executescript(CASE_SCHEMA_SQL)
    conn.commit()
    return conn


def _csv_row_count(csv_path: Path, headers=None) -> int:
    """Count logical records independently of DuckDB's dialect inference."""
    if not csv_path.is_file():
        raise csv.Error(f"Missing parser output: {csv_path.name}")
    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh, strict=True)
        header = next(reader, None)
        if headers is not None:
            headers.append({name.lower() for name in header or []})
        if not header:
            return 0
        count = 0
        for row in reader:
            if not row:
                continue
            if len(row) != len(header):
                raise csv.Error(f"Wrong field count at line {reader.line_num}")
            count += 1
        return count


def _validate_table_name(table_name: str) -> str:
    if not _TABLE_NAME_RE.match(table_name):
        raise ValueError(f"Invalid table name: {table_name!r}")
    return table_name


_ALLOWED_TYPE_OVERRIDES = {"VARCHAR", "BIGINT", "INTEGER", "DOUBLE", "BOOLEAN"}


def ingest_csv_to_duckdb(
    duckdb_path: Path,
    table_name: str,
    csv_files: list[Path],
    append: bool = False,
    evidence_id: str | None = None,
    partition_id: int | None = None,
    types_override: dict[str, str] | None = None,
    import_info: dict | None = None,
) -> int:
    """Load CSVs together. Intake supplies one batch per evidence, partition and table."""
    safe_table = _validate_table_name(table_name)
    # Event payloads can exceed Python's default 128 KiB field limit.
    csv.field_size_limit(max(csv.field_size_limit(), 16 * 1024 * 1024))
    headers = []
    counts = [(str(p), _csv_row_count(p, headers)) for p in csv_files]
    if import_info is not None:
        # Record the fields present in every input before DuckDB merges schemas.
        common = set.intersection(*headers) if headers else set()
        import_info["common_columns"] = sorted(common)
        # Retain schema variation even if no other device exports this column.
        if variable := set().union(*headers) - common:
            import_info["variable_columns"] = sorted(variable)
        import_info["missing_headers"] = sum(not h for h in headers)
    valid_files = [path for path, rows in counts if rows]
    expected = sum(rows for _, rows in counts)
    if not valid_files:
        return 0

    # Amcache exports several schemas with overlapping field names (e.g.
    # IsActive is boolean in device containers and numeric elsewhere).
    types_clause = ", all_varchar=true" if safe_table == "amcache_entries" else ""
    if safe_table in {"lnk_entries", "jumplist_entries"} and any(
        "volumeserialnumber" in h for h in headers
    ):
        # A numeric-looking hex identifier can have significant leading zeroes.
        types_override = {**(types_override or {}), "VolumeSerialNumber": "VARCHAR"}
    if types_override:
        pairs: list[str] = []
        for col, sql_type in types_override.items():
            safe_col = _validate_table_name(col)
            upper_type = sql_type.strip().upper()
            if upper_type not in _ALLOWED_TYPE_OVERRIDES:
                raise ValueError(f"Unsupported type override: {sql_type!r}")
            pairs.append(f"'{safe_col}': '{upper_type}'")
        types_clause = f", types={{{', '.join(pairs)}}}"

    duckdb_path.parent.mkdir(parents=True, exist_ok=True)
    conn = duckdb.connect(str(duckdb_path))
    try:
        conn.execute("BEGIN")
        table_exists = (
            conn.execute(
                "SELECT COUNT(*) FROM information_schema.tables WHERE table_name = ?",
                [safe_table],
            ).fetchone()[0]
            > 0
        )

        read_expr = f"read_csv_auto(?, header=true, union_by_name=true, delim=',', quote=chr(34), escape=chr(34), sample_size=-1{types_clause})"
        projection = "*"
        if evidence_id:
            if not re.fullmatch(r"E[0-9]+", evidence_id):
                raise ValueError("Invalid evidence id")
            projection = f"'{evidence_id}' AS evidence_id, "
            if safe_table != "filesystem_entries":
                projection += f"{int(partition_id)} AS partition_id, "
            projection += "*"
        # A crash can leave DuckDB committed before SQLite records index_csv.
        # Never append that batch again. Identical rows within it are evidence.
        scoped = append and evidence_id is not None and partition_id is not None
        if scoped and table_exists and conn.execute(
            f"SELECT 1 FROM {safe_table} WHERE evidence_id=? AND partition_id=? LIMIT 1",
            [evidence_id, partition_id],
        ).fetchone():
            raise csv.Error(f"{safe_table} already indexed for {evidence_id} p{partition_id}")
        if append and table_exists:
            # Infer each device separately. A later device can introduce columns
            # or text in a previously numeric field. Keep both sources readable.
            conn.execute(
                f"CREATE TEMP TABLE incoming_rows AS SELECT {projection} FROM {read_expr}",
                [valid_files],
            )
            existing = {
                name.lower(): kind
                for name, kind, *_ in conn.execute(f"DESCRIBE {safe_table}").fetchall()
            }
            for name, kind, *_ in conn.execute("DESCRIBE incoming_rows").fetchall():
                col = '"' + name.replace('"', '""') + '"'
                prior = existing.get(name.lower())
                if prior is None:
                    conn.execute(f"ALTER TABLE {safe_table} ADD COLUMN {col} {kind}")
                elif prior != kind and prior != "VARCHAR":
                    conn.execute(
                        f"ALTER TABLE {safe_table} ALTER COLUMN {col} TYPE VARCHAR"
                    )
            count = conn.execute(
                f"INSERT INTO {safe_table} BY NAME SELECT * FROM incoming_rows"
            ).fetchone()[0]
        else:
            conn.execute(
                f"CREATE OR REPLACE TABLE {safe_table} AS SELECT {projection} FROM {read_expr}",
                [valid_files],
            )
            count = conn.execute(f"SELECT COUNT(*) FROM {safe_table}").fetchone()[0]
        if count != expected:
            raise csv.Error(f"Expected {expected} records, imported {count}")
        if scoped and safe_table == "filesystem_entries":
            # This CSV carries its own partition IDs instead of a constant projection.
            matching = conn.execute(
                "SELECT count(*) FROM filesystem_entries WHERE evidence_id=? AND partition_id=?",
                [evidence_id, partition_id],
            ).fetchone()[0]
            if matching != count:
                raise csv.Error("Filesystem rows do not match the requested partition")
        conn.execute("COMMIT")
        return count
    finally:
        conn.close()


def _serialize_value(val: Any) -> Any:
    if isinstance(val, (dt.datetime, dt.date, dt.time)):
        return val.isoformat()
    if isinstance(val, decimal.Decimal):
        return float(val)
    if isinstance(val, (bytes, bytearray)):
        return val.hex()
    return val


def list_duckdb_tables(duckdb_path: Path) -> dict[str, int]:
    """Return a mapping of table_name -> row_count from artifacts.duckdb."""
    if not duckdb_path.exists():
        return {}
    conn = duckdb.connect(str(duckdb_path), read_only=True)
    try:
        rows = conn.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main' ORDER BY table_name"
        ).fetchall()
        counts: dict[str, int] = {}
        for (tbl,) in rows:
            safe_tbl = _validate_table_name(tbl)
            counts[safe_tbl] = conn.execute(
                f"SELECT COUNT(*) FROM {safe_tbl}"
            ).fetchone()[0]
        return counts
    finally:
        conn.close()


def query_duckdb_readonly(
    duckdb_path: Path, sql: str, limit: int = 100
) -> dict[str, Any]:
    """Execute a read-only SQL query against artifacts.duckdb with a strict row cap."""
    if not duckdb_path.exists():
        raise FileNotFoundError(f"DuckDB database not found: {duckdb_path}")
    if limit < 1 or limit > 1000:
        raise ValueError("limit must be between 1 and 1000")

    stripped = sql.strip().rstrip(";")
    if not stripped:
        raise ValueError("SQL query cannot be empty")
    if ";" in stripped:
        raise ValueError("Multiple SQL statements are not allowed")

    first_keyword = stripped.split(None, 1)[0].upper()
    if first_keyword not in {"SELECT", "WITH", "DESCRIBE", "SHOW", "PRAGMA"}:
        raise ValueError(
            f"Read-only queries only; rejected statement starting with {first_keyword}"
        )

    conn = duckdb.connect(str(duckdb_path), read_only=True)
    try:
        cursor = conn.execute(stripped)
        columns = [desc[0] for desc in (cursor.description or [])]
        fetched = cursor.fetchmany(limit + 1)
        truncated = len(fetched) > limit
        rows = [[_serialize_value(cell) for cell in row] for row in fetched[:limit]]
        return {
            "columns": columns,
            "rows": rows,
            "row_count": len(rows),
            "truncated": truncated,
        }
    finally:
        conn.close()
