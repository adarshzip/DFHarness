"""Host-side access and auditing for per-case case.sqlite and artifacts.duckdb."""

from __future__ import annotations

import base64
import datetime as dt
import decimal
import hashlib
import io
import json
import mimetypes
import re
import sqlite3
import shutil
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import duckdb
from PIL import Image

from app import comparison, query_help, timeline, triage
from app import media
from app.segments import load_manifest
from app.review import TrackedQueries, audit_detail, coverage, ensure_review, review_links
from app.config import REPO_ROOT, get_case_dir, get_cases_dir
from app.forensic_queries import (
    run_correlate_time_window,
    run_find_app_artifacts,
    run_find_files_by_category,
    run_get_network_and_transfer_summary,
    run_get_usb_history,
)

_VALID_FINDING_STATUSES = {"unverified", "verified", "rejected"}
_READONLY_SQL_KEYWORDS = {"SELECT", "WITH", "DESCRIBE", "SHOW", "PRAGMA"}
_TABLE_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e]{4,}")
MAX_INSPECT_BYTES = 65536
MAX_SEARCH_FILE_BYTES = 50 * 1024 * 1024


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

    def __init__(self, evidence_id: str | None = None):
        self.evidence_id = evidence_id

    def scoped(self, case_name, evidence_id):
        _, conn = self._open_sqlite(case_name)
        try:
            ids = [r[0] for r in conn.execute("SELECT evidence_id FROM evidence")]
            if evidence_id is None and len(ids) == 1:
                evidence_id = ids[0]
            if evidence_id not in ids:
                raise ValueError(f"Select one evidence_id from {ids} for this preset")
            return CaseStore(evidence_id)
        finally:
            conn.close()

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
        rendered_result: dict | None = None,
    ) -> int:
        eid = self.evidence_id
        if isinstance(args_obj, dict) and "extracted_file_id" in args_obj:
            ef_row = conn.execute(
                """SELECT evidence_id FROM extracted_files f
                JOIN partitions p ON p.id=f.partition_id WHERE f.id=?""",
                (args_obj["extracted_file_id"],),
            ).fetchone()
            if ef_row:
                eid = ef_row[0]
        if not eid and isinstance(args_obj, dict):
            args_obj["case_sources"] = [r[0] for r in conn.execute("SELECT evidence_id FROM evidence ORDER BY rowid")]
        cur = conn.execute(
            """
            INSERT INTO audit_log (
                case_id, evidence_id, timestamp_utc, initiator, tool_name, command_line,
                args_json, exit_code, output_sha256, output_path, duration_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                eid,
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
        if tool_name != "inspect_extracted_image":
            conn.execute("CREATE TABLE IF NOT EXISTS audit_results (audit_id INTEGER PRIMARY KEY, payload TEXT)")
            payload = (
                json.dumps(rendered_result)
                if rendered_result is not None
                else output_bytes.decode("utf-8", errors="replace")
            )
            conn.execute("INSERT INTO audit_results VALUES (?,?)", (cur.lastrowid, payload))
        conn.commit()
        return int(cur.lastrowid)

    def _duckdb_table_counts(self, duckdb_path: Path) -> dict[str, int]:
        if not duckdb_path.is_file():
            return {}
        conn = duckdb.connect(str(duckdb_path), read_only=True, config={"enable_external_access": False})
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

    def artifact_columns(self, case_name: str) -> dict[str, str]:
        """Compact SQL identifiers for the agent, without any evidence values."""
        path = get_case_dir(case_name) / "artifacts.duckdb"
        if not path.is_file():
            return {}
        with duckdb.connect(
            str(path), read_only=True, config={"enable_external_access": False}
        ) as db:
            rows = db.execute("""
                SELECT table_name, column_name FROM information_schema.columns
                WHERE table_schema = 'main' ORDER BY table_name, ordinal_position
            """).fetchall()
        columns: dict[str, list[str]] = {}
        for table, name in rows:
            if _TABLE_NAME_RE.fullmatch(table):
                identifier = (
                    name
                    if _TABLE_NAME_RE.fullmatch(name)
                    else '"' + name.replace('"', '""') + '"'
                )
                columns.setdefault(table, []).append(identifier)
        return {table: ",".join(names) for table, names in columns.items()}

    def list_cases(self) -> list[dict]:
        cases_root = get_cases_dir()
        if not cases_root.exists():
            return []
        lab_root = (REPO_ROOT / "lab").resolve()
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
                    is_practice = entry.name.lower() in {"dfharness_practice", "practice"}
                    if not is_practice and conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='evidence'"
                    ).fetchone():
                        for (host_path,) in conn.execute("SELECT host_path FROM evidence"):
                            if not host_path:
                                continue
                            try:
                                Path(host_path).resolve().relative_to(lab_root)
                                is_practice = True
                                break
                            except (ValueError, OSError):
                                continue
                    item["is_practice"] = is_practice
                    items.append(item)
            finally:
                conn.close()
        return items

    def get_case_summary(self, case_name: str) -> dict:
        case_dir, conn = self._open_sqlite(case_name)
        try:
            case_info = self._get_case_row(conn)
            case_id = case_info["id"]
            sources = [dict(r) for r in conn.execute("SELECT * FROM evidence ORDER BY rowid")]
            for source in sources:
                source["segments"] = load_manifest(conn, source["evidence_id"])
                scan = conn.execute(
                    """SELECT id,args_json FROM audit_log WHERE evidence_id=?
                       AND tool_name='volume_scan' ORDER BY id DESC LIMIT 1""",
                    (source["evidence_id"],),
                ).fetchone()
                if scan:
                    report = json.loads(scan["args_json"])
                    source["volume_scan"] = {
                        "audit_id": scan["id"],
                        "gap_count": report["gap_count"],
                        "image_sectors": report.get("image_sectors"),
                        "sector_size": report.get("sector_size"),
                        "partition_table_audit_id": report.get("partition_table_audit_id"),
                        "gap_ranges": report.get("gap_ranges"),
                        # Legacy scans recorded only the windows within gaps.
                        "gap_windows": [] if "gap_ranges" in report else [
                            {"start_sector": w["start_sector"],
                             "length_sectors": w["end_sector"] - w["start_sector"] + 1}
                            for w in report["windows"] if w["complete"]
                        ],
                        "mode": report.get("mode", "quick"),
                        "anomalies": report.get("anomalies", []),
                        "sectors_read": report.get("sectors_read"),
                        "gap_sectors": report.get("gap_sectors"),
                        "read_limit_reached": report.get("read_limit_reached", False),
                        "edge_sectors": report["edge_sectors"],
                        "skipped_gaps": report["skipped_gaps"],
                        "failed_reads": sum(not w["complete"] for w in report["windows"]),
                        "probe_limit_reached": report["probe_limit_reached"],
                    }
                check = media.last_check(conn, source["evidence_id"])
                source["verification"] = check
                source["media_status"], _ = media.inspect(conn, source, source["segments"], check)
                source["intake_errors"] = [
                    dict(r) for r in conn.execute(
                        """SELECT id,tool_name,exit_code FROM audit_log
                           WHERE evidence_id=? AND initiator='intake' AND exit_code!=0 ORDER BY id""",
                        (source["evidence_id"],),
                    )
                ]
            partitions = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM partitions WHERE case_id = ? ORDER BY id", (case_id,)
                ).fetchall()
            ]
            signature_revision = conn.execute(
                """SELECT COALESCE(MAX(id),0) FROM audit_log
                   WHERE tool_name IN ('hash_and_identify_directory','verify_image')"""
            ).fetchone()[0]
            audit_count = conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE case_id = ?", (case_id,)
            ).fetchone()[0]
            extracted_count = conn.execute(
                "SELECT COUNT(*) FROM extracted_files WHERE case_id = ?", (case_id,)
            ).fetchone()[0]
            tables = ({} if case_info["status"] == "ingesting"
                      else self._duckdb_table_counts(case_dir / "artifacts.duckdb"))
            report = coverage(conn, case_id, tables, partitions)
            findings_count = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE case_id = ?", (case_id,)
            ).fetchone()[0]
        finally:
            conn.close()

        return {
            "case": case_info,
            "evidence": sources,
            "partitions": partitions,
            "artifact_tables": tables,
            "coverage": report,
            "extracted_files_count": extracted_count,
            "audit_log_count": audit_count,
            "signature_revision": signature_revision,
            "findings_count": findings_count,
        }

    def export_audits(self, case_name: str, audit_ids: set[int]) -> list[dict]:
        """Include intake and referenced audits regardless of their position in the log."""
        with closing(self._open_sqlite(case_name)[1]) as db:
            cid = self._get_case_row(db)["id"]
            rows = db.execute(
                """SELECT * FROM audit_log WHERE case_id=? AND
                   (initiator='intake' OR id IN (SELECT value FROM json_each(?)))
                   ORDER BY id""",
                (cid, json.dumps(sorted(audit_ids))),
            )
            return [dict(row) for row in rows]

    def get_audit_log(
        self,
        case_name: str,
        limit: int = 100,
        offset: int = 0,
        order: str = "desc",
        *,
        search: str = "",
        initiator: str = "",
        evidence_id: str = "",
        nonzero: bool = False,
        before_id: int | None = None,
    ) -> list[dict]:
        order_dir = "ASC" if order.lower() == "asc" else "DESC"
        _, conn = self._open_sqlite(case_name)
        try:
            case_info = self._get_case_row(conn)
            clauses = ["case_id = ?"]
            params = [case_info["id"]]
            if before_id is not None:
                clauses.append("id < ?")
                params.append(before_id)
            if initiator:
                clauses.append("initiator = ?")
                params.append(initiator)
            if evidence_id:
                clauses.append("COALESCE(evidence_id, 'case') = ?")
                params.append(evidence_id)
            if nonzero:
                clauses.append("exit_code != 0")
            term = search.strip()
            if term:
                clauses.append("""(CAST(id AS TEXT) = ? OR instr(lower(tool_name), lower(?))
                    OR instr(lower(command_line), lower(?))
                    OR instr(lower(evidence_id), lower(?))
                    OR instr(lower(output_sha256), lower(?)))""")
                params.extend([term.removeprefix("#"), term, term, term, term])
            rows = conn.execute(
                f"""SELECT * FROM audit_log WHERE {" AND ".join(clauses)}
                    ORDER BY id {order_dir} LIMIT ? OFFSET ?""",
                (*params, limit, offset),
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
        offset: int | None = None,
        utc: bool = True,
    ) -> dict:
        if self.evidence_id:
            raise ValueError(
                "Free-form SQL is case-wide. Include evidence_id in the query."
            )
        if limit < 1 or limit > 1000:
            raise ValueError("limit must be between 1 and 1000")
        stripped = sql.strip().rstrip(";")
        if not stripped:
            raise ValueError("SQL query cannot be empty")
        if ";" in stripped:
            raise ValueError("Multiple SQL statements are not allowed")
        first_kw = stripped.split(None, 1)[0].upper()
        if first_kw not in _READONLY_SQL_KEYWORDS:
            raise ValueError(
                f"Read-only queries only; rejected statement starting with {first_kw}"
            )

        issue = None
        if offset is not None:
            if type(offset) is not int or not 0 <= offset <= query_help.MAX_OFFSET:
                raise ValueError(
                    f"offset must be between 0 and {query_help.MAX_OFFSET}"
                )
            issue = query_help.page_issue(stripped)
            if offset and issue:
                raise ValueError(issue)

        case_dir, s_conn = self._open_sqlite(case_name)
        duckdb_path = case_dir / "artifacts.duckdb"
        if not duckdb_path.is_file():
            s_conn.close()
            raise FileNotFoundError(f"DuckDB database not found for {case_name!r}")

        started = time.monotonic()
        try:
            case_info = self._get_case_row(s_conn)
            d_conn = TrackedQueries(duckdb_path, self.evidence_id)
            try:
                try:
                    if utc:
                        d_conn.db.execute("SET TimeZone='UTC'")
                    cursor = d_conn.execute(stripped)
                except (duckdb.BinderException, duckdb.CatalogException) as exc:
                    if initiator != "agent":
                        raise
                    return query_help.schema_feedback(d_conn.db, stripped, exc)
                columns = [desc[0] for desc in (cursor.description or [])]
                fetched = query_help.fetch_page(cursor, offset or 0, limit)
                truncated = len(fetched) > limit
                rows = [
                    [_serialize_value(cell) for cell in row] for row in fetched[:limit]
                ]
            finally:
                d_conn.close()

            duration_ms = int((time.monotonic() - started) * 1000)
            payload = {
                "columns": columns,
                "rows": rows,
                "row_count": len(rows),
                "truncated": truncated,
            }
            args = {
                "sql": stripped,
                "utc": utc,
                "limit": limit,
                "indexed_sources": sorted(d_conn.tables),
            }
            if offset is not None:
                args["offset"] = payload["offset"] = offset
                if (
                    truncated
                    and not issue
                    and offset + len(rows) <= query_help.MAX_OFFSET
                ):
                    payload["next_offset"] = offset + len(rows)
                elif truncated or issue == query_help.SQL_BOUND:
                    payload["paging_hint"] = (
                        issue or "Offset cap reached. Narrow the query."
                    )
            audit_id = self._log_audit(
                s_conn,
                case_id=case_info["id"],
                initiator=initiator,
                tool_name="query_artifacts",
                command_line=f"duckdb[read_only{', UTC' if utc else ''}]: {stripped} (limit={limit}, offset={offset or 0})",
                args_obj=args,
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
                "SELECT f.*,p.evidence_id FROM extracted_files f JOIN partitions p ON p.id=f.partition_id WHERE f.case_id = ? ORDER BY f.id",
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
            result = {
                "extracted_file_id": extracted_file_id,
                "original_path": row["original_path"],
                "sha256": row["sha256"],
                "total_size_bytes": total_size,
                "offset": offset,
                "bytes_read": len(raw_slice),
                "mode": mode,
                "content": rendered,
            }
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
                rendered_result=result,
                duration_ms=duration_ms,
                output_path=row["local_path"],
            )
            return {**result, "audit_id":audit_id}
        finally:
            conn.close()

    def search_extracted_file(
        self,
        case_name: str,
        extracted_file_id: int,
        pattern: str,
        regex: bool = False,
        case_sensitive: bool = False,
        context_lines: int = 2,
        max_matches: int = 50,
        initiator: str = "agent",
    ) -> dict[str, Any]:
        """Search an extracted text/log file by substring or regex with line context."""
        if not pattern:
            raise ValueError("pattern cannot be empty")
        if context_lines < 0 or context_lines > 10:
            raise ValueError("context_lines must be between 0 and 10")
        if max_matches < 1 or max_matches > 200:
            raise ValueError("max_matches must be between 1 and 200")

        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            compiled = re.compile(pattern if regex else re.escape(pattern), flags)
        except re.error as exc:
            raise ValueError(f"Invalid regular expression: {exc}") from exc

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
            if total_size > MAX_SEARCH_FILE_BYTES:
                raise ValueError(
                    f"Extracted file exceeds {MAX_SEARCH_FILE_BYTES} bytes limit for search ({total_size} bytes)"
                )

            lines = host_path.read_text(encoding="utf-8", errors="replace").splitlines()
            matches: list[dict[str, Any]] = []
            total_matches = 0
            for idx, line in enumerate(lines):
                if compiled.search(line):
                    total_matches += 1
                    if len(matches) < max_matches:
                        before_start = max(0, idx - context_lines)
                        matches.append(
                            {
                                "line_number": idx + 1,
                                "line": line,
                                "before": lines[before_start:idx] if context_lines > 0 else [],
                                "after": lines[idx + 1 : idx + 1 + context_lines] if context_lines > 0 else [],
                            }
                        )

            duration_ms = int((time.monotonic() - started) * 1000)
            payload: dict[str, Any] = {
                "extracted_file_id": extracted_file_id,
                "original_path": row["original_path"],
                "sha256": row["sha256"],
                "total_lines": len(lines),
                "total_matches": total_matches,
                "returned_matches": len(matches),
                "truncated": total_matches > max_matches,
                "matches": matches,
            }
            audit_id = self._log_audit(
                conn,
                case_id=case_info["id"],
                initiator=initiator,
                tool_name="search_extracted_file",
                command_line=(
                    f"search id={extracted_file_id} regex={regex} "
                    f"case_sensitive={case_sensitive} pattern={pattern!r}"
                ),
                args_obj={
                    "extracted_file_id": extracted_file_id,
                    "pattern": pattern,
                    "regex": regex,
                    "case_sensitive": case_sensitive,
                    "context_lines": context_lines,
                    "max_matches": max_matches,
                },
                exit_code=0,
                output_bytes=json.dumps(payload).encode("utf-8"),
                duration_ms=duration_ms,
                output_path=row["local_path"],
            )
            payload["audit_id"] = audit_id
            return payload
        finally:
            conn.close()

    def summarize_directory_tree(
        self,
        case_name: str,
        path_prefix: str,
        max_folders: int = 100,
        initiator: str = "agent",
    ) -> dict[str, Any]:
        """Group MFT file counts and timestamps by ParentPath under a directory prefix."""
        if not path_prefix or not path_prefix.strip():
            raise ValueError("path_prefix cannot be empty")
        if max_folders < 1 or max_folders > 500:
            raise ValueError("max_folders must be between 1 and 500")

        cleaned = path_prefix.strip().replace("/", "\\")
        cleaned = re.sub(r"^[A-Za-z]:", "", cleaned).strip("\\")
        if cleaned in {"", "."}:
            norm_prefix = "."
        elif cleaned.startswith(".\\"):
            norm_prefix = cleaned
        else:
            norm_prefix = f".\\{cleaned}"

        case_dir, s_conn = self._open_sqlite(case_name)
        duckdb_path = case_dir / "artifacts.duckdb"
        if not duckdb_path.is_file():
            s_conn.close()
            raise FileNotFoundError(f"DuckDB database not found for {case_name!r}")

        started = time.monotonic()
        try:
            case_info = self._get_case_row(s_conn)
            d_conn = TrackedQueries(duckdb_path, self.evidence_id)
            try:
                tables = {
                    r[0]
                    for r in d_conn.execute(
                        "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'"
                    ).fetchall()
                }
                folders: list[dict[str, Any]] = []
                total_folders = 0
                total_files = 0
                if "mft_entries" in tables:
                    cols = {r[0] for r in d_conn.execute("DESCRIBE mft_entries").fetchall()}
                    size_expr = "SUM(COALESCE(FileSize, 0))" if "FileSize" in cols else "NULL"
                    created_expr = "MIN(Created0x10)" if "Created0x10" in cols else "NULL"
                    modified_expr = "MAX(LastModified0x10)" if "LastModified0x10" in cols else "NULL"

                    where_sql = (
                        "(LOWER(ParentPath) = LOWER(?) OR STARTS_WITH(LOWER(ParentPath), LOWER(?))) "
                        "AND COALESCE(IsDirectory, false) = false"
                    )
                    params = [norm_prefix, f"{norm_prefix}\\"]

                    totals = d_conn.execute(
                        f"SELECT COUNT(DISTINCT ParentPath), COUNT(*) FROM mft_entries WHERE {where_sql}",
                        params,
                    ).fetchone()
                    total_folders = int(totals[0] or 0)
                    total_files = int(totals[1] or 0)

                    rows = d_conn.execute(
                        f"""
                        SELECT
                            ParentPath,
                            COUNT(*) AS file_count,
                            {size_expr} AS total_bytes,
                            {created_expr} AS earliest_created,
                            {modified_expr} AS latest_modified
                        FROM mft_entries
                        WHERE {where_sql}
                        GROUP BY ParentPath
                        ORDER BY ParentPath ASC
                        LIMIT ?
                        """,
                        [*params, max_folders],
                    ).fetchall()
                    for r in rows:
                        folders.append(
                            {
                                "parent_path": r[0],
                                "file_count": int(r[1]),
                                "total_bytes": int(r[2]) if r[2] is not None else None,
                                "earliest_created": _serialize_value(r[3]),
                                "latest_modified": _serialize_value(r[4]),
                            }
                        )
            finally:
                d_conn.close()

            duration_ms = int((time.monotonic() - started) * 1000)
            payload: dict[str, Any] = {
                "normalized_prefix": norm_prefix,
                "folders": folders,
                "total_folders": total_folders,
                "total_files": total_files,
                "truncated": total_folders > max_folders,
            }
            audit_id = self._log_audit(
                s_conn,
                case_id=case_info["id"],
                initiator=initiator,
                tool_name="summarize_directory_tree",
                command_line=f"tree_summary[mft_entries]: prefix={norm_prefix} max_folders={max_folders}",
                args_obj={"indexed_sources": sorted(d_conn.tables), "path_prefix": path_prefix, "normalized_prefix": norm_prefix, "max_folders": max_folders},
                exit_code=0,
                output_bytes=json.dumps(payload).encode("utf-8"),
                duration_ms=duration_ms,
            )
            payload["audit_id"] = audit_id
            return payload
        finally:
            s_conn.close()

    def _run_duckdb_preset(
        self,
        case_name: str,
        tool_name: str,
        command_line: str,
        args_obj: dict[str, Any],
        initiator: str,
        fn: Any,
    ) -> dict[str, Any]:
        """Run a read-only DuckDB forensic preset query and record it in audit_log."""
        case_dir, s_conn = self._open_sqlite(case_name)
        duckdb_path = case_dir / "artifacts.duckdb"
        if not duckdb_path.is_file():
            s_conn.close()
            raise FileNotFoundError(f"DuckDB database not found for {case_name!r}")

        started = time.monotonic()
        try:
            case_info = self._get_case_row(s_conn)
            d_conn = TrackedQueries(duckdb_path, self.evidence_id)
            try:
                payload = fn(d_conn)
            finally:
                d_conn.close()

            duration_ms = int((time.monotonic() - started) * 1000)
            audit_id = self._log_audit(
                s_conn,
                case_id=case_info["id"],
                initiator=initiator,
                tool_name=tool_name,
                command_line=command_line,
                args_obj={**args_obj, "indexed_sources": sorted(d_conn.tables)},
                exit_code=0,
                output_bytes=json.dumps(payload).encode("utf-8"),
                duration_ms=duration_ms,
            )
            payload["audit_id"] = audit_id
            return payload
        finally:
            s_conn.close()

    def find_app_artifacts(
        self,
        case_name: str,
        app_name: str,
        limit: int = 50,
        initiator: str = "agent",
    ) -> dict[str, Any]:
        """Locate MFT logs/databases, folders, Prefetch, Registry, and EVTX rows for an app."""
        return self._run_duckdb_preset(
            case_name=case_name,
            tool_name="find_app_artifacts",
            command_line=f"find_app_artifacts: app={app_name!r} limit={limit}",
            args_obj={"app_name": app_name, "limit": limit},
            initiator=initiator,
            fn=lambda d_conn: run_find_app_artifacts(d_conn, app_name=app_name, limit=limit),
        )

    def compare_files(self, case_name: str, initiator="agent", **filters):
        query = comparison.Comparison(**filters)

        def compare(db):
            with closing(self._open_sqlite(case_name)[1]) as sql:
                # Read the signature cache and scan snapshots in a single transaction.
                sql.execute("BEGIN")
                return comparison.run(db, sql, query)

        return self._run_duckdb_preset(
            case_name=case_name,
            tool_name="compare_files",
            command_line=f"compare_files {query.left} {query.right} {query.kind}",
            args_obj=query.model_dump(),
            initiator=initiator,
            fn=compare,
        )

    def get_case_leads(
        self, case_name: str, limit: int = 5, initiator: str = "agent"
    ) -> dict:
        """Compare all indexed sources before limiting the leads in each category."""
        if self.evidence_id:
            raise ValueError("Case leads require an unscoped case")
        return self._run_duckdb_preset(
            case_name=case_name,
            tool_name="get_case_leads",
            command_line=f"get_case_leads limit={limit}",
            args_obj={"limit": limit},
            initiator=initiator,
            fn=lambda db: triage.run(db, limit),
        )

    def case_timeline(self, case_name: str, initiator="agent", **filters):
        query = timeline.TimelineQuery(**filters)
        if query.evidence_id:
            self.scoped(case_name, query.evidence_id)
        return self._run_duckdb_preset(
            case_name=case_name,
            tool_name="case_timeline",
            command_line=f"case_timeline {query.start_utc or 'first'} .. {query.end_utc or 'last'}",
            args_obj=query.model_dump(),
            initiator=initiator,
            fn=lambda db: timeline.run(db, query),
        )

    def timeline_record(self, case_name, timeline_id, index, initiator="human"):
        citation = audit_detail(self, case_name, timeline_id)
        entry = citation["entry"]
        if (
            entry["tool_name"] != "case_timeline"
            or entry["exit_code"]
            or citation["hash_matches"] is not True
        ):
            raise ValueError("A verified timeline snapshot is required")
        events = citation["result"]["events"]
        if type(index) is not int or not 0 <= index < len(events):
            raise ValueError("Event outside saved timeline page")
        return self._run_duckdb_preset(
            case_name=case_name,
            tool_name="timeline_record",
            command_line=f"timeline_record audit #{timeline_id} event {index + 1}",
            args_obj={"timeline_id": timeline_id, "index": index},
            initiator=initiator,
            fn=lambda db: timeline.lookup(db, events[index]),
        )

    def correlate_time_window(
        self,
        case_name: str,
        start_utc: str,
        end_utc: str,
        limit_per_source: int = 50,
        initiator: str = "agent",
    ) -> dict[str, Any]:
        """Query indexed artifact tables across a UTC time window."""
        return self._run_duckdb_preset(
            case_name=case_name,
            tool_name="correlate_time_window",
            command_line=f"correlate_time_window: {start_utc} .. {end_utc} limit={limit_per_source}",
            args_obj={
                "start_utc": start_utc,
                "end_utc": end_utc,
                "limit_per_source": limit_per_source,
            },
            initiator=initiator,
            fn=lambda d_conn: run_correlate_time_window(
                d_conn,
                start_utc=start_utc,
                end_utc=end_utc,
                limit_per_source=limit_per_source,
            ),
        )

    def find_files_by_category(
        self,
        case_name: str,
        category: str,
        exclude_system_paths: bool = False,
        max_folders: int = 100,
        initiator: str = "agent",
    ) -> dict[str, Any]:
        """Group MFT files by ParentPath for a target file extension category."""
        return self._run_duckdb_preset(
            case_name=case_name,
            tool_name="find_files_by_category",
            command_line=(
                f"find_files_by_category: category={category!r} "
                f"exclude_system_paths={exclude_system_paths} max_folders={max_folders}"
            ),
            args_obj={
                "category": category,
                "exclude_system_paths": exclude_system_paths,
                "max_folders": max_folders,
            },
            initiator=initiator,
            fn=lambda d_conn: run_find_files_by_category(
                d_conn,
                category=category,
                exclude_system_paths=exclude_system_paths,
                max_folders=max_folders,
            ),
        )

    def get_usb_history(
        self,
        case_name: str,
        limit: int = 50,
        initiator: str = "agent",
    ) -> dict[str, Any]:
        """Consolidate USB Registry keys, removable LNK/Jump Lists, and setupapi log locations."""
        return self._run_duckdb_preset(
            case_name=case_name,
            tool_name="get_usb_history",
            command_line=f"get_usb_history: limit={limit}",
            args_obj={"limit": limit},
            initiator=initiator,
            fn=lambda d_conn: run_get_usb_history(d_conn, limit=limit),
        )

    def get_network_and_transfer_summary(
        self,
        case_name: str,
        limit: int = 50,
        initiator: str = "agent",
    ) -> dict[str, Any]:
        """Consolidate SRUM network telemetry, Firewall rules, RDP/SMB events, and downloads."""
        return self._run_duckdb_preset(
            case_name=case_name,
            tool_name="get_network_and_transfer_summary",
            command_line=f"get_network_and_transfer_summary: limit={limit}",
            args_obj={"limit": limit},
            initiator=initiator,
            fn=lambda d_conn: run_get_network_and_transfer_summary(d_conn, limit=limit),
        )

    def get_extracted_file_raw(self, case_name: str, extracted_file_id: int) -> tuple[Path, str]:
        """Resolve an extracted file path safely under extracted/ and return (path, mime_type)."""
        case_dir, conn = self._open_sqlite(case_name)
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
            mime_type, _ = mimetypes.guess_type(row["original_path"])
            return host_path, (mime_type or "application/octet-stream")
        finally:
            conn.close()

    def get_extracted_image_payload(
        self,
        case_name: str,
        extracted_file_id: int,
        max_dim: int = 1024,
        initiator: str = "agent",
    ) -> dict[str, Any]:
        """Load an extracted image, downscale if needed, encode as JPEG base64, and audit."""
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

            raw_bytes = host_path.read_bytes()
            with Image.open(io.BytesIO(raw_bytes)) as img:
                exif = img.getexif()
                orig_format = img.format or "UNKNOWN"
                orig_width, orig_height = img.size
                converted = img.convert("RGB")
                converted.thumbnail((max_dim, max_dim))
                buf = io.BytesIO()
                converted.save(buf, format="JPEG", quality=80)
                jpeg_bytes = buf.getvalue()
                out_width, out_height = converted.size

            duration_ms = int((time.monotonic() - started) * 1000)
            audit_id = self._log_audit(
                conn,
                case_id=case_info["id"],
                initiator=initiator,
                tool_name="inspect_extracted_image",
                command_line=f"inspect_image id={extracted_file_id} max_dim={max_dim}",
                args_obj={"extracted_file_id": extracted_file_id, "max_dim": max_dim},
                exit_code=0,
                output_bytes=raw_bytes,
                duration_ms=duration_ms,
                output_path=row["local_path"],
            )
            return {
                "audit_id": audit_id,
                "extracted_file_id": extracted_file_id,
                "original_path": row["original_path"],
                "sha256": row["sha256"],
                "original_format": orig_format,
                "exif_make": str(exif.get(271, ""))[:256],
                "exif_datetime": str(exif.get(306, ""))[:64],
                "original_dimensions": f"{orig_width}x{orig_height}",
                "sent_dimensions": f"{out_width}x{out_height}",
                "mime_type": "image/jpeg",
                "image_base64": base64.b64encode(jpeg_bytes).decode("ascii"),
            }
        finally:
            conn.close()

    def get_triage_overview(self, case_name: str, initiator: str = "agent") -> dict[str, Any]:
        """Run general Windows DFIR triage baseline queries against artifacts.duckdb."""
        case_dir, s_conn = self._open_sqlite(case_name)
        duckdb_path = case_dir / "artifacts.duckdb"
        started = time.monotonic()
        try:
            case_info = self._get_case_row(s_conn)
            overview: dict[str, Any] = {
                "root_directories": [],
                "user_profiles": [],
                "recent_executions": [],
                "installed_software": [],
                "usb_devices": [],
                "network_usage": [],
                "recent_jumplists": [],
                "recent_shellbags": [],
                "recent_lnk_files": [],
            }
            if duckdb_path.is_file():
                d_conn = TrackedQueries(duckdb_path, self.evidence_id)
                try:
                    tables = {
                        r[0]
                        for r in d_conn.execute(
                            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'"
                        ).fetchall()
                    }
                    if "filesystem_entries" in tables:
                        overview["volumes"] = [
                            dict(partition_id=p, evidence_id=e, entries=n, regular_files=f)
                            for p,e,n,f in d_conn.execute("""
                                SELECT partition_id, evidence_id, count(*), count(*) FILTER (WHERE mode LIKE 'r/r%')
                                FROM filesystem_entries GROUP BY 1,2 ORDER BY 1""").fetchall()
                        ]
                    if "mft_entries" in tables:
                        overview["root_directories"] = [
                            [_serialize_value(v) for v in row]
                            for row in d_conn.execute(
                                "SELECT FileName, EntryNumber, Created0x10, LastModified0x10 "
                                "FROM mft_entries WHERE ParentPath = '.' AND IsDirectory = true "
                                "ORDER BY FileName LIMIT 100"
                            ).fetchall()
                        ]
                        overview["user_profiles"] = [
                            [_serialize_value(v) for v in row]
                            for row in d_conn.execute(
                                "SELECT FileName, EntryNumber, Created0x10 "
                                "FROM mft_entries WHERE LOWER(ParentPath) = '.\\users' AND IsDirectory = true "
                                "ORDER BY FileName LIMIT 50"
                            ).fetchall()
                        ]
                    if "prefetch_entries" in tables:
                        overview["recent_executions"] = [
                            [_serialize_value(v) for v in row]
                            for row in d_conn.execute(
                                "SELECT ExecutableName, RunCount, LastRun "
                                "FROM prefetch_entries WHERE LastRun IS NOT NULL "
                                "ORDER BY LastRun DESC LIMIT 25"
                            ).fetchall()
                        ]
                    if "registry_entries" in tables:
                        overview["installed_software"] = [
                            [_serialize_value(v) for v in row]
                            for row in d_conn.execute(
                                "SELECT KeyPath, ValueName, ValueData, LastWriteTimestamp "
                                "FROM registry_entries WHERE LOWER(KeyPath) LIKE '%uninstall%' "
                                "ORDER BY LastWriteTimestamp DESC NULLS LAST LIMIT 50"
                            ).fetchall()
                        ]
                        try:
                            overview["usb_devices"] = [
                                [_serialize_value(v) for v in row]
                                for row in d_conn.execute(
                                    "SELECT KeyPath, ValueName, ValueData, LastWriteTimestamp "
                                    "FROM registry_entries WHERE LOWER(KeyPath) LIKE '%usbstor%' "
                                    "ORDER BY LastWriteTimestamp DESC NULLS LAST LIMIT 50"
                                ).fetchall()
                            ]
                        except duckdb.Error:
                            pass
                    if "srum_network_usage" in tables:
                        try:
                            srum_cols = {
                                r[0] for r in d_conn.execute("DESCRIBE srum_network_usage").fetchall()
                            }
                            if {"ExeInfo", "BytesSent"}.issubset(srum_cols):
                                recvd_expr = (
                                    "SUM(CAST(BytesRecvd AS BIGINT)) AS TotalRecvd"
                                    if "BytesRecvd" in srum_cols
                                    else "NULL AS TotalRecvd"
                                )
                                overview["network_usage"] = [
                                    [_serialize_value(v) for v in row]
                                    for row in d_conn.execute(
                                        f"SELECT ExeInfo, SUM(CAST(BytesSent AS BIGINT)) AS TotalSent, "
                                        f"{recvd_expr} FROM srum_network_usage "
                                        "GROUP BY ExeInfo ORDER BY TotalSent DESC NULLS LAST LIMIT 25"
                                    ).fetchall()
                                ]
                        except duckdb.Error:
                            pass
                    if "jumplist_entries" in tables:
                        try:
                            overview["recent_jumplists"] = [
                                [_serialize_value(v) for v in row]
                                for row in d_conn.execute(
                                    "SELECT AppIdDescription, "
                                    "COALESCE(NULLIF(LocalPath, ''), NULLIF(Path, ''), TargetIDAbsolutePath) AS TargetPath, "
                                    "LastModified, InteractionCount "
                                    "FROM jumplist_entries ORDER BY LastModified DESC NULLS LAST LIMIT 25"
                                ).fetchall()
                            ]
                        except duckdb.Error:
                            pass
                    if "shellbag_entries" in tables:
                        try:
                            overview["recent_shellbags"] = [
                                [_serialize_value(v) for v in row]
                                for row in d_conn.execute(
                                    "SELECT AbsolutePath, Value, FirstInteracted, LastInteracted "
                                    "FROM shellbag_entries ORDER BY LastInteracted DESC NULLS LAST LIMIT 25"
                                ).fetchall()
                            ]
                        except duckdb.Error:
                            pass
                    if "lnk_entries" in tables:
                        try:
                            overview["recent_lnk_files"] = [
                                [_serialize_value(v) for v in row]
                                for row in d_conn.execute(
                                    "SELECT SourceFile, "
                                    "COALESCE(NULLIF(LocalPath, ''), TargetIDAbsolutePath) AS TargetPath, "
                                    "DriveType, VolumeLabel, TargetModified "
                                    "FROM lnk_entries ORDER BY TargetModified DESC NULLS LAST LIMIT 25"
                                ).fetchall()
                            ]
                        except duckdb.Error:
                            pass
                finally:
                    d_conn.close()

            duration_ms = int((time.monotonic() - started) * 1000)
            audit_id = self._log_audit(
                s_conn,
                case_id=case_info["id"],
                initiator=initiator,
                tool_name="get_triage_overview",
                command_line=(
                    "triage_overview[read_only]: root_dirs, users, recent_prefetch, "
                    "uninstall_registry, usbstor, srum_network, jumplists, shellbags, lnk_files"
                ),
                args_obj={"indexed_sources": sorted(d_conn.tables) if duckdb_path.is_file() else []},
                exit_code=0,
                output_bytes=json.dumps(overview).encode("utf-8"),
                duration_ms=duration_ms,
            )
            overview["audit_id"] = audit_id
            return overview
        finally:
            s_conn.close()

    def query_extracted_sqlite(
        self,
        case_name: str,
        extracted_file_id: int,
        sql: str,
        limit: int = 100,
        initiator: str = "agent",
    ) -> dict[str, Any]:
        """Run a read-only SQL query against an extracted SQLite database file."""
        if limit < 1 or limit > 1000:
            raise ValueError("limit must be between 1 and 1000")
        stripped = sql.strip().rstrip(";")
        if not stripped:
            raise ValueError("SQL query cannot be empty")
        if ";" in stripped:
            raise ValueError("Multiple SQL statements are not allowed")
        first_kw = stripped.split(None, 1)[0].upper()
        if first_kw not in {"SELECT", "WITH", "PRAGMA", "EXPLAIN"}:
            raise ValueError(f"Read-only queries only; rejected statement starting with {first_kw}")

        case_dir, s_conn = self._open_sqlite(case_name)
        started = time.monotonic()
        try:
            case_info = self._get_case_row(s_conn)
            row = s_conn.execute(
                "SELECT * FROM extracted_files WHERE id = ? AND case_id = ?",
                (extracted_file_id, case_info["id"]),
            ).fetchone()
            if row is None:
                raise FileNotFoundError(f"extracted_file_id {extracted_file_id} not found")

            host_path = self._resolve_extracted_host_path(case_dir, row["local_path"])
            if not host_path.is_file():
                raise FileNotFoundError(f"Extracted file missing on disk: {host_path}")

            wal = s_conn.execute(
                """SELECT id, local_path FROM extracted_files WHERE case_id=? AND partition_id=?
                   AND original_path=? AND local_path=? ORDER BY id DESC LIMIT 1""",
                (
                    case_info["id"],
                    row["partition_id"],
                    row["original_path"] + "-wal",
                    row["local_path"] + "-wal",
                ),
            ).fetchone()
            with tempfile.TemporaryDirectory() as scratch:
                uri = host_path.as_uri() + "?mode=ro&immutable=1"
                if wal:
                    # SQLite can create shared memory while reading a WAL. Work on
                    # private copies so neither registered extraction changes.
                    wal_path = self._resolve_extracted_host_path(
                        case_dir, wal["local_path"]
                    )
                    snapshot = Path(scratch) / "store"
                    shutil.copyfile(host_path, snapshot)
                    shutil.copyfile(wal_path, Path(scratch) / "store-wal")
                    uri = snapshot.as_uri() + "?mode=ro"
                with closing(sqlite3.connect(uri, uri=True)) as ext_conn:
                    ext_conn.execute("PRAGMA trusted_schema=OFF")
                    ext_conn.execute("PRAGMA query_only=ON")
                    cursor = ext_conn.execute(stripped)
                    columns = [desc[0] for desc in (cursor.description or [])]
                    fetched = cursor.fetchmany(limit + 1)
                    truncated = len(fetched) > limit
                    rows = [
                        [_serialize_value(cell) for cell in r] for r in fetched[:limit]
                    ]

            duration_ms = int((time.monotonic() - started) * 1000)
            payload: dict[str, Any] = {
                "extracted_file_id": extracted_file_id,
                "original_path": row["original_path"],
                "wal_file_id": wal["id"] if wal else None,
                "columns": columns,
                "rows": rows,
                "row_count": len(rows),
                "truncated": truncated,
            }
            audit_id = self._log_audit(
                s_conn,
                case_id=case_info["id"],
                initiator=initiator,
                tool_name="query_extracted_sqlite",
                command_line=f"sqlite[ro,id={extracted_file_id}]: {stripped} (limit={limit})",
                args_obj={
                    "extracted_file_id": extracted_file_id,
                    "wal_file_id": payload["wal_file_id"],
                    "sql": stripped,
                    "limit": limit,
                },
                exit_code=0,
                output_bytes=json.dumps(payload).encode("utf-8"),
                duration_ms=duration_ms,
                output_path=row["local_path"],
            )
            payload["audit_id"] = audit_id
            return payload
        finally:
            s_conn.close()

    def list_findings(self, case_name: str) -> list[dict]:
        _, conn = self._open_sqlite(case_name)
        try:
            case_info = self._get_case_row(conn)
            rows = conn.execute(
                "SELECT * FROM findings WHERE case_id = ? ORDER BY id DESC",
                (case_info["id"],),
            ).fetchall()
            ensure_review(conn)
            reviews = {}
            for review in conn.execute("SELECT * FROM finding_reviews ORDER BY rowid DESC"):
                record = dict(review)
                record["replays"] = json.loads(record.pop("replays_json", "[]"))
                reviews.setdefault(review["finding_id"], []).append(record)
            out: list[dict] = []
            for r in rows:
                item = dict(r)
                item["reviews"] = reviews.get(item["id"], [])
                item["artifact_ref"] = json.loads(item.pop("artifact_ref_json"))
                item["audit_ids"] = json.loads(item.pop("audit_ids_json"))
                item["sources"] = [r[0] for r in conn.execute(
                    """SELECT DISTINCT coalesce(evidence_id,'Case') FROM audit_log
                       WHERE id IN (SELECT value FROM json_each(?)) ORDER BY 1""", (r["audit_ids_json"],))]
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
            if "partition_id" in artifact_ref:
                part = conn.execute("SELECT evidence_id FROM partitions WHERE id=?", (artifact_ref["partition_id"],)).fetchone()
                if not part or artifact_ref.get("evidence_id", part[0]) != part[0]:
                    raise ValueError("Unknown partition or evidence ID mismatch")
                artifact_ref = {**artifact_ref, "evidence_id": part[0]}
            if "evidence_id" in artifact_ref and not conn.execute(
                "SELECT 1 FROM evidence WHERE evidence_id=?", (artifact_ref["evidence_id"],)
            ).fetchone():
                raise ValueError("Unknown evidence ID")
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

    def update_finding_status(
        self,
        case_name: str,
        finding_id: int,
        status: str,
        note: str = "",
        replay_ids: list[int] | None = None,
    ) -> dict:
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
            if cur.rowcount == 0:
                raise FileNotFoundError(f"Finding {finding_id} not found")
            ensure_review(conn)
            row = conn.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
            links = review_links(
                conn, case_info["id"], json.loads(row["audit_ids_json"]), replay_ids
            )
            # The update above holds the write lock while upgrading legacy review histories.
            if not any(
                c["name"] == "replays_json"
                for c in conn.execute("PRAGMA table_info(finding_reviews)")
            ):
                conn.execute(
                    "ALTER TABLE finding_reviews ADD COLUMN replays_json TEXT NOT NULL DEFAULT '[]'"
                )
            conn.execute(
                """INSERT INTO finding_reviews
                         (finding_id,timestamp_utc,status,note,replays_json) VALUES (?,?,?,?,?)""",
                (finding_id, now, status, note, json.dumps(links)),
            )
            conn.commit()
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
