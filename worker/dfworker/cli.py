"""Command-line interface for the dfworker forensic container."""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

from dfworker.audit import AuditedRunner
from dfworker.db import list_duckdb_tables, query_duckdb_readonly
from dfworker.intake import run_intake
from dfworker.tools import get_inode_metadata, list_directory


def _load_case_context(case_dir: Path) -> tuple[sqlite3.Connection, dict, dict[int, dict]]:
    sqlite_path = case_dir / "case.sqlite"
    if not sqlite_path.exists():
        raise FileNotFoundError(f"case.sqlite not found in {case_dir}")

    conn = sqlite3.connect(str(sqlite_path))
    conn.row_factory = sqlite3.Row
    case_row = conn.execute("SELECT * FROM cases LIMIT 1").fetchone()
    if case_row is None:
        raise RuntimeError("No case record found in case.sqlite")

    part_rows = conn.execute("SELECT * FROM partitions WHERE case_id = ?", (case_row["id"],)).fetchall()
    parts = {int(r["id"]): dict(r) for r in part_rows}
    return conn, dict(case_row), parts


def cmd_intake(args: argparse.Namespace) -> None:
    result = run_intake(
        image_path=Path(args.image),
        case_dir=Path(args.case_dir),
        case_name=args.case_name,
    )
    print(json.dumps(result, indent=2))


def cmd_summary(args: argparse.Namespace) -> None:
    case_dir = Path(args.case_dir)
    conn, case_info, parts = _load_case_context(case_dir)
    audit_count = conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE case_id = ?", (case_info["id"],)
    ).fetchone()[0]
    extracted_count = conn.execute(
        "SELECT COUNT(*) FROM extracted_files WHERE case_id = ?", (case_info["id"],)
    ).fetchone()[0]
    conn.close()

    out = {
        "case": case_info,
        "partitions": list(parts.values()),
        "artifact_tables": list_duckdb_tables(case_dir / "artifacts.duckdb"),
        "extracted_files_count": extracted_count,
        "audit_log_count": audit_count,
    }
    print(json.dumps(out, indent=2))


def cmd_query(args: argparse.Namespace) -> None:
    duckdb_path = Path(args.case_dir) / "artifacts.duckdb"
    result = query_duckdb_readonly(duckdb_path, args.sql, limit=args.limit)
    print(json.dumps(result, indent=2))


def cmd_list_dir(args: argparse.Namespace) -> None:
    case_dir = Path(args.case_dir)
    conn, case_info, parts = _load_case_context(case_dir)
    part = parts.get(args.partition_id)
    if part is None:
        conn.close()
        raise ValueError(f"Unknown partition_id: {args.partition_id}")

    runner = AuditedRunner(conn, case_id=case_info["id"], initiator="human")
    res, entries = list_directory(
        runner,
        Path(case_info["image_path"]),
        int(part["start_sector"]),
        inode=args.inode,
    )
    conn.close()
    print(
        json.dumps(
            {
                "audit_id": res.audit_id,
                "exit_code": res.exit_code,
                "entries": [
                    {
                        "entry_type": e.entry_type,
                        "deleted": e.deleted,
                        "inode": e.inode,
                        "name": e.name,
                    }
                    for e in entries
                ],
            },
            indent=2,
        )
    )


def cmd_istat(args: argparse.Namespace) -> None:
    case_dir = Path(args.case_dir)
    conn, case_info, parts = _load_case_context(case_dir)
    part = parts.get(args.partition_id)
    if part is None:
        conn.close()
        raise ValueError(f"Unknown partition_id: {args.partition_id}")

    runner = AuditedRunner(conn, case_id=case_info["id"], initiator="human")
    res = get_inode_metadata(
        runner,
        Path(case_info["image_path"]),
        int(part["start_sector"]),
        args.inode,
    )
    conn.close()
    print(
        json.dumps(
            {
                "audit_id": res.audit_id,
                "exit_code": res.exit_code,
                "output_sha256": res.output_sha256,
                "stdout": res.stdout.decode("utf-8", errors="replace"),
                "stderr": res.stderr.decode("utf-8", errors="replace"),
            },
            indent=2,
        )
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dfworker", description="Read-only forensic worker CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_intake = sub.add_parser("intake", help="Run baseline extraction and indexing on a disk image")
    p_intake.add_argument("--image", required=True, help="Path to disk image (.dd, .raw, .E01)")
    p_intake.add_argument("--case-dir", required=True, help="Case output directory")
    p_intake.add_argument("--case-name", required=True, help="Human-readable case name")
    p_intake.set_defaults(func=cmd_intake)

    p_summary = sub.add_parser("summary", help="Print case metadata and artifact table counts")
    p_summary.add_argument("--case-dir", required=True)
    p_summary.set_defaults(func=cmd_summary)

    p_query = sub.add_parser("query", help="Run read-only SQL against artifacts.duckdb")
    p_query.add_argument("--case-dir", required=True)
    p_query.add_argument("--sql", required=True)
    p_query.add_argument("--limit", type=int, default=100)
    p_query.set_defaults(func=cmd_query)

    p_ls = sub.add_parser("list-dir", help="List directory entries using fls")
    p_ls.add_argument("--case-dir", required=True)
    p_ls.add_argument("--partition-id", type=int, required=True)
    p_ls.add_argument("--inode", default=None)
    p_ls.set_defaults(func=cmd_list_dir)

    p_istat = sub.add_parser("istat", help="Inspect inode metadata using istat")
    p_istat.add_argument("--case-dir", required=True)
    p_istat.add_argument("--partition-id", type=int, required=True)
    p_istat.add_argument("--inode", required=True)
    p_istat.set_defaults(func=cmd_istat)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
