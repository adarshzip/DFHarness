"""Command-line interface for the dfworker forensic container."""

from __future__ import annotations

import argparse
import csv
import json
import re
import sqlite3
import uuid
from pathlib import Path

from dfworker.audit import AuditedRunner
from dfworker.db import list_duckdb_tables, query_duckdb_readonly
from dfworker.intake import run_intake
from dfworker.tools import (
    extract_inode,
    get_inode_metadata,
    hash_and_identify_directory,
    inspect_archive_file,
    list_directory,
    run_recmd,
)


def _load_case_context(
    case_dir: Path,
) -> tuple[sqlite3.Connection, dict, dict[int, dict]]:
    sqlite_path = case_dir / "case.sqlite"
    if not sqlite_path.exists():
        raise FileNotFoundError(f"case.sqlite not found in {case_dir}")

    conn = sqlite3.connect(str(sqlite_path))
    conn.row_factory = sqlite3.Row
    case_row = conn.execute("SELECT * FROM cases LIMIT 1").fetchone()
    if case_row is None:
        raise RuntimeError("No case record found in case.sqlite")

    part_rows = conn.execute(
        "SELECT p.*, e.image_path FROM partitions p JOIN evidence e USING(evidence_id) WHERE p.case_id = ?",
        (case_row["id"],),
    ).fetchall()
    parts = {int(r["id"]): dict(r) for r in part_rows}
    return conn, dict(case_row), parts


def cmd_intake(args: argparse.Namespace) -> None:
    result = run_intake(
        image_path=Path(args.image),
        case_dir=Path(args.case_dir),
        case_name=args.case_name,
        host_path=args.host_path,
        add=args.add,
        label=args.label,
        notes=args.notes,
        acquired_at=args.acquired_at,
        deep_scan=args.deep_scan,
    )
    print(json.dumps(result, indent=2))


def cmd_search_disk(args):
    from dfworker.content import search

    conn, case, _ = _load_case_context(Path(args.case_dir))
    try:
        request = json.loads(args.request)
        eid = request["evidence_id"]
        row = conn.execute(
            "SELECT image_path FROM evidence WHERE case_id=? AND evidence_id=?", (case["id"], eid)
        ).fetchone()
        if row is None:
            raise ValueError("Unknown evidence")
        runner = AuditedRunner(conn, case["id"], args.initiator, eid)
        print(json.dumps(search(runner, Path(row["image_path"]), request)))
    finally:
        conn.close()


def cmd_summary(args: argparse.Namespace) -> None:
    case_dir = Path(args.case_dir)
    conn, case_info, parts = _load_case_context(case_dir)
    evidence = [dict(r) for r in conn.execute("SELECT * FROM evidence ORDER BY rowid")]
    audit_count = conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE case_id = ?", (case_info["id"],)
    ).fetchone()[0]
    extracted_count = conn.execute(
        "SELECT COUNT(*) FROM extracted_files WHERE case_id = ?", (case_info["id"],)
    ).fetchone()[0]
    conn.close()

    out = {
        "case": case_info,
        "evidence": evidence,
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

    runner = AuditedRunner(
        conn,
        case_id=case_info["id"],
        initiator=args.initiator,
        evidence_id=part["evidence_id"],
    )
    res, entries = list_directory(
        runner,
        Path(part["image_path"]),
        int(part["start_sector"]),
        inode=args.inode,
    )
    conn.close()
    print(
        json.dumps(
            {
                "evidence_id": part["evidence_id"],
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

    runner = AuditedRunner(
        conn,
        case_id=case_info["id"],
        initiator=args.initiator,
        evidence_id=part["evidence_id"],
    )
    res = get_inode_metadata(
        runner,
        Path(part["image_path"]),
        int(part["start_sector"]),
        args.inode,
    )
    conn.close()
    print(
        json.dumps(
            {
                "evidence_id": part["evidence_id"],
                "audit_id": res.audit_id,
                "exit_code": res.exit_code,
                "output_sha256": res.output_sha256,
                "stdout": res.stdout.decode("utf-8", errors="replace"),
                "stderr": res.stderr.decode("utf-8", errors="replace"),
            },
            indent=2,
        )
    )


def cmd_extract(args: argparse.Namespace) -> None:
    case_dir = Path(args.case_dir)
    conn, case_info, parts = _load_case_context(case_dir)
    part = parts.get(args.partition_id)
    if part is None:
        conn.close()
        raise ValueError(f"Unknown partition_id: {args.partition_id}")

    original_path = args.original_path or f"inode:{args.inode}"
    raw_name = Path(original_path).name or "artifact"
    safe_inode = re.sub(r"[^A-Za-z0-9._-]", "_", args.inode)
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", raw_name)
    dest_path = (
        case_dir
        / "extracted"
        / f"p{args.partition_id}"
        / "adhoc"
        / str(uuid.uuid4())
        / f"{safe_inode}_{safe_name[:160]}"
    )

    runner = AuditedRunner(
        conn,
        case_id=case_info["id"],
        initiator=args.initiator,
        evidence_id=part["evidence_id"],
    )
    info = extract_inode(
        runner,
        Path(part["image_path"]),
        int(part["start_sector"]),
        args.inode,
        dest_path,
    )
    if not info.get("ok"):
        conn.close()
        print(json.dumps(info, indent=2))
        raise SystemExit(1)

    cur = conn.execute(
        """
        INSERT INTO extracted_files (
            case_id, partition_id, inode, original_path,
            local_path, sha256, size_bytes, file_type, audit_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            case_info["id"],
            args.partition_id,
            args.inode,
            original_path,
            info["local_path"],
            info["sha256"],
            info["size_bytes"],
            info["file_type"],
            info["audit_id"],
        ),
    )
    conn.commit()
    extracted_file_id = int(cur.lastrowid)
    conn.close()

    print(
        json.dumps(
            {
                "extracted_file_id": extracted_file_id,
                "evidence_id": part["evidence_id"],
                "audit_id": info["audit_id"],
                "local_path": info["local_path"],
                "md5": info["md5"],
                "sha1": info["sha1"],
                "sha256": info["sha256"],
                "size_bytes": info["size_bytes"],
                "file_type": info["file_type"],
            },
            indent=2,
        )
    )


def cmd_hash_dir(args: argparse.Namespace) -> None:
    case_dir = Path(args.case_dir)
    conn, case_info, parts = _load_case_context(case_dir)
    part = parts.get(args.partition_id)
    if part is None:
        conn.close()
        raise ValueError(f"Unknown partition_id: {args.partition_id}")

    runner = AuditedRunner(
        conn,
        case_id=case_info["id"],
        initiator=args.initiator,
        evidence_id=part["evidence_id"],
    )
    try:
        result = hash_and_identify_directory(
            runner=runner,
            case_dir=case_dir,
            image_path=Path(part["image_path"]),
            partition_id=args.partition_id,
            start_sector=int(part["start_sector"]),
            path_prefix=args.path_prefix,
            max_files=args.max_files,
        )
    finally:
        conn.close()
    print(json.dumps(result, indent=2))


def cmd_inspect_archive(args: argparse.Namespace) -> None:
    case_dir = Path(args.case_dir)
    conn, case_info, _ = _load_case_context(case_dir)
    part = conn.execute(
        "SELECT evidence_id FROM extracted_files f JOIN partitions p ON p.id=f.partition_id WHERE f.id=?",
        (args.extracted_file_id,),
    ).fetchone()
    if not part:
        raise ValueError("Unknown extracted file")
    runner = AuditedRunner(
        conn,
        case_id=case_info["id"],
        initiator=args.initiator,
        evidence_id=part["evidence_id"],
    )
    try:
        result = inspect_archive_file(
            runner=runner,
            conn=conn,
            case_dir=case_dir,
            case_id=case_info["id"],
            extracted_file_id=args.extracted_file_id,
            extract_members=args.extract_member or [],
            max_members=args.max_members,
        )
    finally:
        conn.close()
    print(json.dumps(result, indent=2))


def cmd_recmd_key(args: argparse.Namespace) -> None:
    case_dir = Path(args.case_dir).resolve()
    extracted_root = (case_dir / "extracted").resolve()
    hive_rel = Path(args.hive_path)
    if hive_rel.is_absolute():
        raise ValueError("hive-path must be relative to the extracted directory")
    hive_full = (extracted_root / hive_rel).resolve()
    try:
        hive_full.relative_to(extracted_root)
    except ValueError as exc:
        raise ValueError("hive-path escapes extracted directory") from exc
    if not hive_full.is_file():
        raise FileNotFoundError(f"Hive file not found: {args.hive_path}")

    conn, case_info, _ = _load_case_context(case_dir)
    part = conn.execute(
        "SELECT evidence_id FROM extracted_files f JOIN partitions p ON p.id=f.partition_id WHERE f.local_path=?",
        (str(hive_full),),
    ).fetchone()
    if not part:
        raise ValueError("Hive is not a registered extraction")
    out_dir = case_dir / "parsed" / "adhoc_recmd" / str(uuid.uuid4())
    runner = AuditedRunner(
        conn,
        case_id=case_info["id"],
        initiator=args.initiator,
        evidence_id=part["evidence_id"],
    )
    res, csvs = run_recmd(runner, hive_full, out_dir, key_path=args.key_path)
    conn.close()

    columns: list[str] = []
    rows: list[list[str]] = []
    truncated = False
    max_rows = 200
    for csv_file in csvs:
        with csv_file.open(
            "r", encoding="utf-8-sig", errors="replace", newline=""
        ) as fh:
            reader = csv.reader(fh)
            header = next(reader, None)
            if not header:
                continue
            if not columns:
                columns = header
            for row in reader:
                if len(rows) >= max_rows:
                    truncated = True
                    break
                rows.append(row)
        if truncated:
            break

    print(
        json.dumps(
            {
                "evidence_id": part["evidence_id"],
                "audit_id": res.audit_id,
                "exit_code": res.exit_code,
                "columns": columns,
                "rows": rows,
                "truncated": truncated,
            },
            indent=2,
        )
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dfworker", description="Read-only forensic worker CLI"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_intake = sub.add_parser(
        "intake", help="Run baseline extraction and indexing on a disk image"
    )
    p_intake.add_argument("--host-path")
    p_intake.add_argument("--add", action="store_true")
    p_intake.add_argument("--label", default="")
    p_intake.add_argument("--notes", default="")
    p_intake.add_argument("--deep-scan", action="store_true")
    p_intake.add_argument("--acquired-at", default="")
    p_intake.add_argument(
        "--image", required=True, help="Path to disk image (.dd, .raw, .E01)"
    )
    p_intake.add_argument("--case-dir", required=True, help="Case output directory")
    p_intake.add_argument("--case-name", required=True, help="Human-readable case name")
    p_intake.set_defaults(func=cmd_intake)

    disk = sub.add_parser("search-disk", help="Search a bounded logical image range")
    disk.add_argument("--case-dir", required=True)
    disk.add_argument("--initiator", choices=["human", "agent"], required=True)
    disk.add_argument("--request", required=True)
    disk.set_defaults(func=cmd_search_disk)

    p_summary = sub.add_parser(
        "summary", help="Print case metadata and artifact table counts"
    )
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
    p_ls.add_argument("--initiator", choices=["human", "agent"], default="human")
    p_ls.set_defaults(func=cmd_list_dir)

    p_istat = sub.add_parser("istat", help="Inspect inode metadata using istat")
    p_istat.add_argument("--case-dir", required=True)
    p_istat.add_argument("--partition-id", type=int, required=True)
    p_istat.add_argument("--inode", required=True)
    p_istat.add_argument("--initiator", choices=["human", "agent"], default="human")
    p_istat.set_defaults(func=cmd_istat)

    p_extract = sub.add_parser(
        "extract", help="Extract an inode to case extracted/ directory"
    )
    p_extract.add_argument("--case-dir", required=True)
    p_extract.add_argument("--partition-id", type=int, required=True)
    p_extract.add_argument("--inode", required=True)
    p_extract.add_argument("--original-path", default=None)
    p_extract.add_argument("--initiator", choices=["human", "agent"], default="human")
    p_extract.set_defaults(func=cmd_extract)

    p_recmd = sub.add_parser(
        "recmd-key", help="Query a specific Registry key from an extracted hive"
    )
    p_recmd.add_argument("--case-dir", required=True)
    p_recmd.add_argument(
        "--hive-path", required=True, help="Relative path under extracted/"
    )
    p_recmd.add_argument("--key-path", required=True)
    p_recmd.add_argument("--initiator", choices=["human", "agent"], default="human")
    p_recmd.set_defaults(func=cmd_recmd_key)

    p_hash_dir = sub.add_parser(
        "hash-dir", help="Hash and magic-byte identify all files under a path prefix"
    )
    p_hash_dir.add_argument("--case-dir", required=True)
    p_hash_dir.add_argument("--partition-id", type=int, required=True)
    p_hash_dir.add_argument("--path-prefix", required=True)
    p_hash_dir.add_argument("--max-files", type=int, default=200)
    p_hash_dir.add_argument("--initiator", choices=["human", "agent"], default="agent")
    p_hash_dir.set_defaults(func=cmd_hash_dir)

    p_archive = sub.add_parser(
        "inspect-archive", help="Inspect archive members, hashes, and signatures"
    )
    p_archive.add_argument("--case-dir", required=True)
    p_archive.add_argument("--extracted-file-id", type=int, required=True)
    p_archive.add_argument("--extract-member", action="append", default=[])
    p_archive.add_argument("--max-members", type=int, default=200)
    p_archive.add_argument("--initiator", choices=["human", "agent"], default="agent")
    p_archive.set_defaults(func=cmd_inspect_archive)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
