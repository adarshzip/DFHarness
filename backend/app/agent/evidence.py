"""Bounded context for the investigator. Leave the original audit snapshot intact."""

import json
import sqlite3
from contextlib import closing

from app.query_help import SQL_BOUND
from app.review import minimum_rows, partition_coverage
from app.timeline import MAX_OFFSET, TimelineQuery


def _warnings(store, case, aid, scope):
    with closing(store._open_sqlite(case)[1]) as db:
        cid = store._get_case_row(db)["id"]
        entry = db.execute(
            "SELECT args_json FROM audit_log WHERE id=? AND case_id=?", (aid, cid)
        ).fetchone()
        if entry is None:
            return ["Audit metadata unavailable. Import coverage unknown."]
        tables = set(json.loads(entry["args_json"]).get("indexed_sources", []))
        if scope and scope.source:
            tables.add(scope.source)
        if not tables:
            return []
        parts = db.execute(
            "SELECT id,evidence_id,profile FROM partitions WHERE case_id=?", (cid,)
        ).fetchall()
        coverage = partition_coverage(db, cid, parts)

    warnings = []
    recorded = set()
    for part in coverage:
        eid, pid = part["evidence_id"], part["partition_id"]
        if scope and (
            (scope.evidence_id and scope.evidence_id != eid)
            or (scope.partition_id and scope.partition_id != pid)
        ):
            continue
        if reads := part.get("unfinished_reads"):
            warnings.append(
                f"{eid} p{pid} · {len(reads)} intake {'read' if len(reads) == 1 else 'reads'} without a recorded outcome. "
                "Missing results cannot establish absence."
            )
        if part.get("unconfirmed_indexes"):
            warnings.append(
                f"{eid} p{pid} · Filesystem scan completed without a recorded import outcome. "
                "Indexed rows may be incomplete."
            )
        for item in part["imports"]:
            table = item["table"].lower()
            if table not in tables:
                continue
            recorded.add(table)
            if item["status"] == "indexed":
                continue
            prefix = f"{eid} p{pid} {table} import #{item['audit_id']}"
            issues = [item["status"].replace("_", " ")]
            if fields := item.get("missing_fields"):
                names = ", ".join(f[:80] for f in fields[:12])
                if len(fields) > 12:
                    names += f" and {len(fields) - 12} more"
                issues.append(
                    f"at least one input lacks {names}. NULL cannot establish absence"
                )
            for key in ("omitted", "rejected", "parser_exit"):
                if item.get(key):
                    issues.append(f"{key}={item[key]}")
            warnings.append(prefix + " · " + ". ".join(issues))
    for table in sorted(tables - recorded):
        warnings.append(f"{table} has no tracked import in scope. Coverage unknown.")
    if "filesystem_entries" in tables:
        warnings.append(
            "Filesystem entries describe indexed metadata. Missing names cannot "
            "rule out surviving content, including in unallocated space."
        )
    return warnings


def annotate(store, case, result, scope: TimelineQuery | None = None):
    """Only a timeline's validated filters establish scope. SQL may join or rename fields."""
    if "error" in result or not result.get("audit_id"):
        return result
    result = result.copy()
    count = len(result["events" if scope else "rows"])
    offset = scope.offset if scope else result.get("offset", 0)
    more = result["truncated"]
    minimum = minimum_rows(offset, count, more)
    limits = []
    if more:
        limits.append(
            f"At least {minimum} rows match this query. This page contains {count}."
        )
    if offset:
        limits.append(
            f"Requested offset {offset}. Earlier rows, if any, are outside this page."
        )
    if result.get("paging_hint") == SQL_BOUND:
        limits.append(
            "SQL restricts the result window. This page cannot establish the total."
        )
    if scope:
        result.update(offset=offset, row_count=count)
        if more and offset + count <= MAX_OFFSET:
            result["next_offset"] = offset + count
        if scope.source and scope.source not in result["included"]:
            limits.append(f"{scope.source} was not searched. No usable timeline index.")
        if result["skipped"]:
            limits.append(
                "Timeline skipped sources. Check skipped before interpreting results."
            )
    if not count:
        limits.append(
            "Empty page. Check import coverage and filters before inferring absence."
        )
    try:
        warnings = _warnings(store, case, result["audit_id"], scope)
    except (sqlite3.Error, json.JSONDecodeError):
        # Preserve the completed result and audit ID if coverage becomes unavailable.
        warnings = ["Could not read import coverage. Do not infer absence."]
    if warnings:
        limits.append(
            "Import limits by device and partition"
            if scope
            else "Case-wide import limits. Apply only to the relevant device and partition."
        )
        limits.extend(warnings[:8])
        if len(warnings) > 8:
            limits.append(
                f"{len(warnings) - 8} further limits. Check get_case_summary coverage."
            )
    if limits:
        result["evidence_limits"] = limits
    result["minimum_rows"] = minimum
    return result
