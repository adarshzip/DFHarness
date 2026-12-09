"""Host-side access and auditing for per-case case.sqlite and artifacts.duckdb."""

from __future__ import annotations

import datetime as dt
import decimal
import hashlib
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

import duckdb

from app.config import get_case_dir, get_cases_dir

_VALID_FINDING_STATUSES = {"unverified", "verified", "rejected"}
_READONLY_SQL_KEYWORDS = {"SELECT", "WITH", "DESCRIBE", "SHOW", "PRAGMA"}
_TABLE_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e]{4,}")
MAX_INSPECT_BYTES = 65536


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _serialize_value(val: Any) -> Any:
    if isinstance(val, (dt.datetime, dt.date, dt.time)):
        return val.isoformat()
    if isinstance(val, decimal.Decimal):
        return float(val)
    if isinstance(val, (bytes, bytearray)):
        return val.hex()
    return val


def _format_hex_dump(data: bytes, base_offset: int) -> str:
    lines: list[str] = []
    for idx in range(0, len(data), 16):
        chunk = data[idx : idx + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{base_offset + idx:08x}  {hex_part:<47}  |{ascii_part}|")
    return "\n".join(lines)


class CaseStore:
    """Reads case metadata, runs audited DuckDB queries, and manages findings."""

    def _open_sqlite(self, case_name: str) -> tuple[Path, sqlite3.Connection]:
        case_dir = get_case_dir(case_name)
        sqlite_path = case_dir / "case.sqlite"
        if not sqlite_path.is_file():
            raise FileNotFoundError(f"Case database not found for {case_name!r}")
        conn = sqlite3.connect(str(sqlite_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return case_dir, conn

    def _get_case_row(self, conn: sqlite3.Connection) -> dict:
        row = conn.execute("SELECT * FROM cases LIMIT 1").fetchone()
        if row is None:
            raise RuntimeError("No case record found in case.sqlite")
        return dict(row)

    def _log_audit(
        self,
        conn: sqlite3.Connection,
        case_id: str,
        initiator: str,
        tool_name: str,
        command_line: str,
        args_obj: dict | list,
        exit_code: int,
        output_bytes: bytes,
        duration_ms: int,
        output_path: str | None = None,
    ) -> int:
        cur = conn.execute(
            """
            INSERT INTO audit_log (
                case_id, timestamp_utc, initiator, tool_name, command_line,
                args_json, exit_code, output_sha256, output_path, duration_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                _utc_now_iso(),
                initiator,
                tool_name,
                command_line,
                json.dumps(args_obj),
                exit_code,
                _sha256_bytes(output_bytes),
                output_path,
                duration_ms,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)

    def _duckdb_table_counts(self, duckdb_path: Path) -> dict[str, int]:
        if not duckdb_path.is_file():
            return {}
        conn = duckdb.connect(str(duckdb_path), read_only=True)
        try:
            tables = conn.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'main' ORDER BY table_name"
            ).fetchall()
            counts: dict[str, int] = {}
            for (tbl,) in tables:
                if _TABLE_NAME_RE.match(tbl):
                    counts[tbl] = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            return counts
        finally:
            conn.close()

    def list_cases(self) -> list[dict]:
        cases_root = get_cases_dir()
        if not cases_root.exists():
            return []
        items: list[dict] = []
        for entry in sorted(cases_root.iterdir()):
            sqlite_path = entry / "case.sqlite"
            if not entry.is_dir() or not sqlite_path.is_file():
                continue
            conn = sqlite3.connect(str(sqlite_path))
            conn.row_factory = sqlite3.Row
            try:
                row = conn.execute("SELECT * FROM cases LIMIT 1").fetchone()
                if row:
                    item = dict(row)
                    item["case_dir_name"] = entry.name
                    items.append(item)
            finally:
                conn.close()
        return items

    def get_case_summary(self, case_name: str) -> dict:
        case_dir, conn = self._open_sqlite(case_name)
        try:
            case_info = self._get_case_row(conn)
            case_id = case_info["id"]
            partitions = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM partitions WHERE case_id = ? ORDER BY id", (case_id,)
                ).fetchall()
            ]
            audit_count = conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE case_id = ?", (case_id,)
            ).fetchone()[0]
            extracted_count = conn.execute(
                "SELECT COUNT(*) FROM extracted_files WHERE case_id = ?", (case_id,)
            ).fetchone()[0]
            findings_count = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE case_id = ?", (case_id,)
            ).fetchone()[0]
        finally:
            conn.close()

        return {
            "case": case_info,
            "partitions": partitions,
            "artifact_tables": self._duckdb_table_counts(case_dir / "artifacts.duckdb"),
            "extracted_files_count": extracted_count,
            "audit_log_count": audit_count,
            "findings_count": findings_count,
        }

    def get_audit_log(
        self,
        case_name: str,
        limit: int = 100,
        offset: int = 0,
        order: str = "desc",
    ) -> list[dict]:
        order_dir = "ASC" if order.lower() == "asc" else "DESC"
        _, conn = self._open_sqlite(case_name)
        try:
            case_info = self._get_case_row(conn)
            rows = conn.execute(
                f"""
                SELECT * FROM audit_log
                WHERE case_id = ?
                ORDER BY id {order_dir}
                LIMIT ? OFFSET ?
                """,
                (case_info["id"], limit, offset),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def query_artifacts(
        self,
        case_name: str,
        sql: str,
        limit: int = 100,
        initiator: str = "human",
    ) -> dict:
        if limit < 1 or limit > 1000:
            raise ValueError("limit must be between 1 and 1000")
        stripped = sql.strip().rstrip(";")
        if not stripped:
            raise ValueError("SQL query cannot be empty")
        if ";" in stripped:
            raise ValueError("Multiple SQL statements are not allowed")
        first_kw = stripped.split(None, 1)[0].upper()
        if first_kw not in _READONLY_SQL_KEYWORDS:
            raise ValueError(f"Read-only queries only; rejected statement starting with {first_kw}")

        case_dir, s_conn = self._open_sqlite(case_name)
        duckdb_path = case_dir / "artifacts.duckdb"
        if not duckdb_path.is_file():
            s_conn.close()
            raise FileNotFoundError(f"DuckDB database not found for {case_name!r}")

        started = time.monotonic()
        try:
            case_info = self._get_case_row(s_conn)
            d_conn = duckdb.connect(str(duckdb_path), read_only=True)
            try:
                cursor = d_conn.execute(stripped)
                columns = [desc[0] for desc in (cursor.description or [])]
                fetched = cursor.fetchmany(limit + 1)
                truncated = len(fetched) > limit
                rows = [[_serialize_value(cell) for cell in row] for row in fetched[:limit]]
            finally:
                d_conn.close()

            duration_ms = int((time.monotonic() - started) * 1000)
            payload = {
                "columns": columns,
                "rows": rows,
                "row_count": len(rows),
                "truncated": truncated,
            }
            audit_id = self._log_audit(
                s_conn,
                case_id=case_info["id"],
                initiator=initiator,
                tool_name="query_artifacts",
                command_line=f"duckdb[read_only]: {stripped} (limit={limit})",
                args_obj={"sql": stripped, "limit": limit},
                exit_code=0,
                output_bytes=json.dumps(payload).encode("utf-8"),
                duration_ms=duration_ms,
            )
            payload["audit_id"] = audit_id
            return payload
        finally:
            s_conn.close()

    def list_extracted_files(self, case_name: str) -> list[dict]:
        case_dir, conn = self._open_sqlite(case_name)
        try:
            case_info = self._get_case_row(conn)
            rows = conn.execute(
                "SELECT * FROM extracted_files WHERE case_id = ? ORDER BY id",
                (case_info["id"],),
            ).fetchall()
            items: list[dict] = []
            for r in rows:
                item = dict(r)
                local_path = item["local_path"]
                if local_path.startswith("/case/extracted/"):
                    item["rel_extracted_path"] = local_path[len("/case/extracted/") :]
                else:
                    extracted_root = (case_dir / "extracted").resolve()
                    try:
                        item["rel_extracted_path"] = str(
                            Path(local_path).resolve().relative_to(extracted_root)
                        )
                    except ValueError:
                        item["rel_extracted_path"] = None
                items.append(item)
            return items
        finally:
            conn.close()

    def _resolve_extracted_host_path(self, case_dir: Path, stored_local_path: str) -> Path:
        extracted_root = (case_dir / "extracted").resolve()
        if stored_local_path.startswith("/case/"):
            candidate = (case_dir / stored_local_path[len("/case/") :]).resolve()
        else:
            candidate = Path(stored_local_path).resolve()
        candidate.relative_to(extracted_root)
        return candidate

    def inspect_extracted_file(
        self,
        case_name: str,
        extracted_file_id: int,
        mode: str = "text",
        offset: int = 0,
        length: int = 4096,
        initiator: str = "agent",
    ) -> dict:
        if mode not in {"text", "hex", "strings"}:
            raise ValueError("mode must be one of: text, hex, strings")
        if offset < 0:
            raise ValueError("offset must be >= 0")
        if length < 1 or length > MAX_INSPECT_BYTES:
            raise ValueError(f"length must be between 1 and {MAX_INSPECT_BYTES}")

        case_dir, conn = self._open_sqlite(case_name)
        started = time.monotonic()
        try:
            case_info = self._get_case_row(conn)
            row = conn.execute(
                "SELECT * FROM extracted_files WHERE id = ? AND case_id = ?",
                (extracted_file_id, case_info["id"]),
            ).fetchone()
            if row is None:
                raise FileNotFoundError(f"extracted_file_id {extracted_file_id} not found")

            host_path = self._resolve_extracted_host_path(case_dir, row["local_path"])
            if not host_path.is_file():
                raise FileNotFoundError(f"Extracted file missing on disk: {host_path}")

            total_size = host_path.stat().st_size
            with host_path.open("rb") as fh:
                fh.seek(offset)
                raw_slice = fh.read(length)

            if mode == "text":
                rendered = raw_slice.decode("utf-8", errors="replace")
            elif mode == "hex":
                rendered = _format_hex_dump(raw_slice, offset)
            else:
                matches = [
                    m.group(0).decode("ascii", errors="ignore")
                    for m in _PRINTABLE_RUN_RE.finditer(raw_slice)
                ]
                rendered = "\n".join(matches)

            duration_ms = int((time.monotonic() - started) * 1000)
            audit_id = self._log_audit(
                conn,
                case_id=case_info["id"],
                initiator=initiator,
                tool_name="inspect_extracted_file",
                command_line=f"inspect id={extracted_file_id} mode={mode} offset={offset} length={length}",
                args_obj={
                    "extracted_file_id": extracted_file_id,
                    "mode": mode,
                    "offset": offset,
                    "length": length,
                },
                exit_code=0,
                output_bytes=raw_slice,
                duration_ms=duration_ms,
                output_path=row["local_path"],
            )
            return {
                "audit_id": audit_id,
                "extracted_file_id": extracted_file_id,
                "original_path": row["original_path"],
                "sha256": row["sha256"],
                "total_size_bytes": total_size,
                "offset": offset,
                "bytes_read": len(raw_slice),
                "mode": mode,
                "content": rendered,
            }
        finally:
            conn.close()

    def list_findings(self, case_name: str) -> list[dict]:
        _, conn = self._open_sqlite(case_name)
        try:
            case_info = self._get_case_row(conn)
            rows = conn.execute(
                "SELECT * FROM findings WHERE case_id = ? ORDER BY id DESC",
                (case_info["id"],),
            ).fetchall()
            out: list[dict] = []
            for r in rows:
                item = dict(r)
                item["artifact_ref"] = json.loads(item.pop("artifact_ref_json"))
                item["audit_ids"] = json.loads(item.pop("audit_ids_json"))
                out.append(item)
            return out
        finally:
            conn.close()

    def create_finding(
        self,
        case_name: str,
        title: str,
        observation: str,
        assessment: str,
        artifact_ref: dict,
        audit_ids: list[int],
        created_by: str = "agent",
    ) -> dict:
        if not audit_ids:
            raise ValueError("audit_ids must contain at least one valid audit_log id")
        _, conn = self._open_sqlite(case_name)
        try:
            case_info = self._get_case_row(conn)
            case_id = case_info["id"]
            placeholders = ",".join("?" for _ in audit_ids)
            found_rows = conn.execute(
                f"SELECT id FROM audit_log WHERE case_id = ? AND id IN ({placeholders})",
                [case_id, *audit_ids],
            ).fetchall()
            found_ids = {int(r["id"]) for r in found_rows}
            missing = [aid for aid in audit_ids if aid not in found_ids]
            if missing:
                raise ValueError(f"Unknown audit_ids for case {case_name}: {missing}")

            now = _utc_now_iso()
            cur = conn.execute(
                """
                INSERT INTO findings (
                    case_id, title, observation, assessment, status,
                    artifact_ref_json, audit_ids_json, created_by, updated_at_utc
                ) VALUES (?, ?, ?, ?, 'unverified', ?, ?, ?, ?)
                """,
                (
                    case_id,
                    title,
                    observation,
                    assessment,
                    json.dumps(artifact_ref),
                    json.dumps(audit_ids),
                    created_by,
                    now,
                ),
            )
            conn.commit()
            finding_id = int(cur.lastrowid)
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            item = dict(row)
            item["artifact_ref"] = json.loads(item.pop("artifact_ref_json"))
            item["audit_ids"] = json.loads(item.pop("audit_ids_json"))
            return item
        finally:
            conn.close()

    def update_finding_status(self, case_name: str, finding_id: int, status: str) -> dict:
        if status not in _VALID_FINDING_STATUSES:
            raise ValueError(f"Invalid status: {status!r}")
        _, conn = self._open_sqlite(case_name)
        try:
            case_info = self._get_case_row(conn)
            now = _utc_now_iso()
            cur = conn.execute(
                """
                UPDATE findings SET status = ?, updated_at_utc = ?
                WHERE id = ? AND case_id = ?
                """,
                (status, now, finding_id, case_info["id"]),
            )
            conn.commit()
            if cur.rowcount == 0:
                raise FileNotFoundError(f"Finding {finding_id} not found")
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            item = dict(row)
            item["artifact_ref"] = json.loads(item.pop("artifact_ref_json"))
            item["audit_ids"] = json.loads(item.pop("audit_ids_json"))
            return item
        finally:
            conn.close()

    def list_messages(self, case_name: str) -> list[dict]:
        _, conn = self._open_sqlite(case_name)
        try:
            case_info = self._get_case_row(conn)
            rows = conn.execute(
                "SELECT * FROM messages WHERE case_id = ? ORDER BY id ASC",
                (case_info["id"],),
            ).fetchall()
            out: list[dict] = []
            for r in rows:
                item = dict(r)
                raw_tc = item.pop("tool_calls_json")
                item["tool_calls"] = json.loads(raw_tc) if raw_tc else []
                out.append(item)
            return out
        finally:
            conn.close()

    def append_message(
        self,
        case_name: str,
        role: str,
        content: str,
        tool_calls: list | None = None,
    ) -> dict:
        _, conn = self._open_sqlite(case_name)
        try:
            case_info = self._get_case_row(conn)
            now = _utc_now_iso()
            tc_json = json.dumps(tool_calls) if tool_calls is not None else None
            cur = conn.execute(
                """
                INSERT INTO messages (case_id, role, content, tool_calls_json, timestamp_utc)
                VALUES (?, ?, ?, ?, ?)
                """,
                (case_info["id"], role, content, tc_json, now),
            )
            conn.commit()
            msg_id = int(cur.lastrowid)
            return {
                "id": msg_id,
                "case_id": case_info["id"],
                "role": role,
                "content": content,
                "tool_calls": tool_calls or [],
                "timestamp_utc": now,
            }
        finally:
            conn.close()

    def clear_messages(self, case_name: str) -> int:
        """Delete chat messages for a case without modifying audit_log or findings."""
        _, conn = self._open_sqlite(case_name)
        try:
            case_info = self._get_case_row(conn)
            cur = conn.execute(
                "DELETE FROM messages WHERE case_id = ?",
                (case_info["id"],),
            )
            conn.commit()
            return int(cur.rowcount)
        finally:
            conn.close()
