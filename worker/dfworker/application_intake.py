"""Discover and index application stores independently of OS and profile layout."""

from __future__ import annotations

import csv
import json
import shutil
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

import duckdb

from dfworker.applications import SCHEMAS
from dfworker.db import ingest_csv_to_duckdb
from dfworker.storage import storage_failure

# Limits are per volume and per family so large generic stores cannot crowd
# out browser history or mail. Skipped stores remain visible in the inventory.
LIMITS = {
    "outlook": (32, 4 << 30),
    "eml": (500, 32 << 20),
    "mbox": (32, 1 << 30),
    "srum": (8, 1 << 30),
    "history": (128, 1 << 30),
    "sqlite": (256, 64 << 20),
    "db": (256, 64 << 20),
}


def candidates(db_path, pid):
    with duckdb.connect(str(db_path), read_only=True) as db:
        rows = db.execute(
            r"""
        SELECT name, inode, size_bytes FROM filesystem_entries
        WHERE partition_id=? AND mode LIKE 'r/%'
        AND regexp_matches(lower(name),
        '([.](pst|ost|eml|mbox|sqlite|sqlite3|db)|/(history|history.db|activitiescache.db|srudb.dat))(-wal)?$')
        ORDER BY name,inode
        """,
            [pid],
        ).fetchall()
    by_path = {name: (inode, size) for name, inode, size in rows}
    for name, inode, size in rows:
        leaf = name.rsplit("/", 1)[-1].lower()
        if leaf.endswith("-wal"):
            continue
        if leaf.endswith((".pst", ".ost")):
            family = "outlook"
        elif leaf.endswith(".mbox"):
            family = "mbox"
        elif leaf.endswith(".eml"):
            family = "eml"
        elif leaf == "srudb.dat":
            family = "srum"
        elif leaf in ("history", "history.db", "places.sqlite", "activitiescache.db"):
            family = "history"
        else:
            family = "db" if leaf.endswith(".db") else "sqlite"
        yield (
            family,
            name,
            inode,
            size,
            by_path.get(name + "-wal")
            if family in {"history", "sqlite", "db"}
            else None,
        )


def index_applications(
    runner, db_path, pid, case_dir, image, sector, extract, progress
):
    folder = case_dir / "parsed" / f"p{pid}" / "applications"
    folder.mkdir(parents=True, exist_ok=True)
    inventory = folder / "application_sources.csv"
    outputs = defaultdict(list)
    seen = defaultdict(int)
    complete = True
    eid = runner.evidence_id

    def parse(family, name, inode, size, wal, number):
        parser = "sqlite" if family in {"history", "db"} else family
        seen[family] += 1
        max_count, max_size = LIMITS[family]
        total = (size or 0) + (wal[1] if wal else 0)
        if total <= 0:
            return "empty", {}
        if seen[family] > max_count or total > max_size:
            return "limit", {}
        if shutil.disk_usage(case_dir).free < total * 2 + (512 << 20):
            return "low_space", {}
        # Generated paths only. Never use evidence-controlled path components.
        subdir = folder / str(number)
        persistent = case_dir / "extracted" / f"p{pid}" / "applications" / str(number)
        with tempfile.TemporaryDirectory(dir=folder) as scratch:
            keep = family in {"history", "srum"}
            source = (persistent if keep else Path(scratch)) / "store"
            for suffix, key, expected in [("", inode, size)] + (
                [("-wal", *wal)] if wal else []
            ):
                dest = Path(str(source) + suffix)
                if keep:
                    ok = extract(key, name + suffix, dest)
                else:
                    res = runner.run(
                        "icat",
                        ["icat", "-o", str(sector), str(image), key],
                        stdout_to_file=dest,
                    )
                    ok = res.exit_code == 0
                if not ok or dest.stat().st_size != expected:
                    return "extraction_failed", {}
            if parser == "sqlite":
                with source.open("rb") as f:
                    if f.read(16) != b"SQLite format 3\x00":
                        return ("non_sqlite" if family == "db" else "unrecognized"), {}
                if keep:
                    # SQLite may create a shared-memory file. Keep original copies pristine.
                    for suffix in ("", "-wal") if wal else ("",):
                        shutil.copyfile(
                            str(source) + suffix, Path(scratch) / ("store" + suffix)
                        )
                    source = Path(scratch) / "store"
            result = runner.run(
                "parse_" + parser,
                [
                    sys.executable,
                    "-m",
                    "dfworker.applications",
                    parser,
                    str(source),
                    name,
                    inode,
                    str(subdir),
                ],
                output_path=subdir,
            )
            if result.exit_code:
                if b"unsupported file format" in result.stderr:
                    return "unsupported_format", {}
                return "parser_failed", {}
            counts = json.loads(result.stdout)
            for table in counts:
                if table not in SCHEMAS:
                    raise ValueError("Unexpected application output")
                outputs[table].append(subdir / (table + ".csv"))
            if set(counts) == {"application_databases"}:
                return "schema_only", counts
            return "parsed" if counts else "no_records", counts

    with inventory.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "source_path",
                "source_inode",
                "size_bytes",
                "family",
                "wal_inode",
                "status",
                "row_counts",
            ]
        )
        for i, args in enumerate(candidates(db_path, pid), 1):
            runner.check_cancelled()
            family, name, inode, size, wal = args
            if i == 1 or i % 25 == 0:
                progress(f"{eid} p{pid} · application store {i}")
            status, counts = parse(*args, i)
            writer.writerow(
                [
                    name,
                    inode,
                    size,
                    family,
                    wal[0] if wal else None,
                    status,
                    json.dumps(counts),
                ]
            )
            if status not in {
                "parsed",
                "no_records",
                "empty",
                "non_sqlite",
                "schema_only",
            }:
                complete = False
                runner.record_custom(
                    "application_source",
                    f"p{pid} {family} {status}",
                    dict(partition=pid, family=family, inode=inode, path=name, reason=status),
                    1,
                    status.encode(),
                    0,
                )
    if not seen:
        return True
    outputs["application_sources"].append(inventory)
    for table, files in outputs.items():
        runner.check_cancelled()
        # Avoid inferring IDs, addresses, numeric-looking subjects or paths as numbers.
        with files[0].open(newline="", encoding="utf-8") as f:
            fields = next(csv.reader(f))
        numeric = {
            "BytesSent",
            "BytesRecvd",
            "visit_count",
            "typed_count",
            "total_bytes",
            "received_bytes",
            "size_bytes",
        }
        types = {field: "BIGINT" if field in numeric else "VARCHAR" for field in fields}
        info = dict(table=table, partition=pid, files=list(map(str, files)))
        try:
            count = ingest_csv_to_duckdb(
                db_path,
                table,
                files,
                append=True,
                evidence_id=eid,
                partition_id=pid,
                types_override=types,
                import_info=info,
            )
            info["rows"] = count
            message = f"{count} rows indexed"
        except (duckdb.Error, csv.Error, UnicodeError) as exc:
            if storage_failure(exc):
                raise
            complete = False
            message = f"Import failed ({type(exc).__name__})"
            info["error"] = message
        runner.record_custom(
            "index_csv",
            f"index_csv p{pid} {table}",
            info,
            int("error" in info),
            message.encode(),
            0,
        )
        progress(f"{eid} p{pid} · {table} · {message}")
    return complete
