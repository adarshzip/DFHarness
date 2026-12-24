"""Index Windows Task Scheduler definitions as configuration evidence."""

import csv
from datetime import datetime, timezone
import json
import re
import xml.etree.ElementTree as ET

import duckdb

from dfworker.db import ingest_csv_to_duckdb
from dfworker.storage import storage_failure

ROOT = "/windows/system32/tasks/"
MAX_FILES = 512
MAX_SIZE = 256 * 1024
FIELDS = ("source_path", "source_inode", "task_name", "enabled", "triggers", "actions")


def boundary(value):
    result = dict(raw=value, utc=None, basis="unspecified")
    if not value:
        return result
    result["basis"] = "invalid"
    if not re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?", value
    ):
        return result
    try:
        if value[-6:-5] in ("+", "-") and int(value[-2:]) >= 60:
            return result
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            result["basis"] = "local_offset_unknown"
        else:
            result["utc"] = stamp.astimezone(timezone.utc).isoformat()
            result["basis"] = "explicit_offset"
    except (ValueError, OverflowError):
        pass
    return result


def parse_task(data, path, inode):
    if len(data) > MAX_SIZE:
        raise ValueError("Oversized definition")
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    text = data.decode(encoding)
    if "\0" in text or "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError("Unsupported XML")
    root = ET.fromstring(text)
    ns = (
        "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
        if root.tag.startswith("{")
        else ""
    )
    if root.tag != ns + "Task":
        raise ValueError("Unexpected root")

    def field(node, name):
        return (node.findtext(ns + name) or "").strip() or None

    triggers = [
        dict(
            kind=t.tag.removeprefix(ns),
            enabled=field(t, "Enabled"),
            start=boundary(field(t, "StartBoundary")),
        )
        for t in root.findall(f"{ns}Triggers/*")
        if t.tag.startswith(ns)
    ]
    actions = [
        dict(
            kind=a.tag.removeprefix(ns),
            command=field(a, "Command"),
            class_id=field(a, "ClassId"),
        )
        for a in root.findall(f"{ns}Actions/*")
        if a.tag.startswith(ns)
    ]
    if not actions:
        raise ValueError("No task actions")
    return (
        path,
        str(inode),
        "\\" + path[len(ROOT) :].replace("/", "\\"),
        root.findtext(f"{ns}Settings/{ns}Enabled"),
        json.dumps(triggers),
        json.dumps(actions),
    )


def index_tasks(runner, db_path, pid, case_dir, extract):
    with duckdb.connect(str(db_path), read_only=True) as db:
        candidates = db.execute(
            """SELECT name,inode,size_bytes,count(*) OVER ()
            FROM filesystem_entries WHERE partition_id=? AND evidence_id=?
            AND starts_with(lower(name),?) AND mode LIKE 'r/r%'
            AND NOT ends_with(name,' (deleted)') AND NOT ends_with(name,' ($FILE_NAME)')
            ORDER BY starts_with(lower(name),? || 'microsoft/'),name,inode LIMIT ?""",
            [pid, runner.evidence_id, ROOT, ROOT, MAX_FILES],
        ).fetchall()
    if not candidates:
        return True
    file = case_dir / "parsed" / f"p{pid}" / "task_definitions.csv"
    file.parent.mkdir(parents=True, exist_ok=True)
    info = dict(
        partition=pid,
        table="task_definitions",
        files=[str(file)],
        omitted=candidates[0][3] - len(candidates),
        rejected=0,
    )
    with file.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(FIELDS)
        for i, (name, inode, size, _) in enumerate(candidates):
            runner.check_cancelled()
            dest = case_dir / "extracted" / f"p{pid}" / "tasks" / f"{i}.xml"
            try:
                if (
                    not size
                    or not 0 < size <= MAX_SIZE
                    or not extract(inode, name, dest)
                    or dest.stat().st_size != size
                ):
                    raise ValueError("Missing or incomplete task file")
                writer.writerow(parse_task(dest.read_bytes(), name, inode))
            except InterruptedError:
                raise
            except (ET.ParseError, ValueError, OSError) as exc:
                if storage_failure(exc):
                    raise
                info["rejected"] += 1
                runner.record_custom(
                    "task_definition",
                    f"p{pid} task unavailable",
                    dict(partition=pid, source_path=name, source_inode=inode),
                    1,
                    b"Skipped task definition",
                    0,
                )
    try:
        info["rows"] = ingest_csv_to_duckdb(
            db_path,
            "task_definitions",
            [file],
            append=True,
            evidence_id=runner.evidence_id,
            partition_id=pid,
            types_override={k: "VARCHAR" for k in FIELDS},
            import_info=info,
        )
    except (csv.Error, duckdb.Error, UnicodeError) as exc:
        if storage_failure(exc):
            raise
        info["error"] = type(exc).__name__
    complete = not (info["rejected"] or info["omitted"] or "error" in info)
    runner.record_custom(
        "index_csv",
        f"index_csv p{pid} task_definitions",
        info,
        int(not complete),
        json.dumps(info).encode(),
        0,
    )
    return complete
