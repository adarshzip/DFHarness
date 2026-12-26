"""Case-local evidence snapshots, review history, and conservative coverage."""

import hashlib
import json
import re
from contextlib import closing

import duckdb

from app.query_help import SQL_BOUND

BASELINE = """filesystem_entries mft_entries usn_journal registry_entries shimcache_entries
shellbag_entries lnk_entries jumplist_entries amcache_entries evtx_records prefetch_entries
prefetch_timeline recycle_bin_entries srum_app_usage srum_network_usage srum_network_connections
browser_history browser_downloads browser_visits mail_messages outlook_items application_sources
application_databases windows_activity srum_app_timeline""".split()

REPLAY = {
    "query_artifacts",
    "query_extracted_sqlite",
    "inspect_extracted_file",
    "search_extracted_file",
    "get_triage_overview",
    "get_usb_history",
    "get_network_and_transfer_summary",
    "find_files_by_category",
    "find_app_artifacts",
    "correlate_time_window",
    "case_timeline",
    "timeline_record",
    "get_case_leads",
    "compare_files",
    "summarize_directory_tree",
}


class TrackedQueries:
    """Record successful SELECT references, including SQL inside presets."""

    def __init__(self, path, evidence_id=None):
        self.db = duckdb.connect(
            str(path), read_only=True, config={"enable_external_access": False}
        )
        self.tables = set()
        if evidence_id:
            if not re.fullmatch(r"E[0-9]+", evidence_id):
                raise ValueError("Invalid evidence ID")
            # Only fixed preset SQL uses these views. Free-form SQL remains case-wide.
            tables = self.db.execute("""SELECT table_name FROM information_schema.columns
                WHERE column_name='evidence_id' AND table_schema='main'""").fetchall()
            for (table,) in tables:
                if not re.fullmatch(r"[a-zA-Z0-9_]+", table):
                    raise ValueError("Invalid artifact table")
                self.db.execute(f"""CREATE TEMP VIEW "{table}" AS
                    SELECT * FROM artifacts.main."{table}" WHERE evidence_id='{evidence_id}'""")

    def execute(self, sql, *args):
        cursor = self.db.execute(sql, *args)
        if sql.lstrip().lower().startswith(("select", "with")):
            try:
                self.tables.update(t.lower() for t in self.db.get_table_names(sql))
            except (AttributeError, duckdb.Error):
                pass
        return cursor

    def close(self):
        self.db.close()


def ensure_review(db):
    db.execute("""CREATE TABLE IF NOT EXISTS finding_reviews (
        finding_id INTEGER, timestamp_utc TEXT, status TEXT, note TEXT)""")


def ensure_replays(db):
    db.execute("""CREATE TABLE IF NOT EXISTS audit_replays (
        replay_id INTEGER PRIMARY KEY, original_id INTEGER NOT NULL,
        original_sha256 TEXT NOT NULL, replay_sha256 TEXT NOT NULL)""")


def review_links(db, case_id, citations, replay_ids):
    """Accept only server-recorded replay pairs with intact SQL or timeline snapshots."""
    if not replay_ids:
        return []
    ensure_replays(db)
    partitions = db.execute(
        "SELECT id,evidence_id,profile FROM partitions WHERE case_id=?", (case_id,)
    ).fetchall()
    coverage = partition_coverage(db, case_id, partitions)
    links = []
    for rid in replay_ids:
        if type(rid) is not int or not 0 < rid < 2**63:
            raise ValueError("Invalid replay ID")
        if any(link["replay_id"] == rid for link in links):
            raise ValueError("Duplicate replay ID")
        pair = db.execute(
            "SELECT * FROM audit_replays WHERE replay_id=?", (rid,)
        ).fetchone()
        if not pair or pair["original_id"] not in citations:
            raise ValueError(
                f"Replay #{rid} does not belong to a citation on this finding"
            )
        tables = set()
        query = None
        for key in ("original", "replay"):
            row = db.execute(
                """SELECT output_sha256, payload, args_json FROM audit_log
                JOIN audit_results ON audit_id=id WHERE case_id=? AND id=?""",
                (case_id, pair[key + "_id"]),
            ).fetchone()
            expected = pair[key + "_sha256"]
            if (
                not row
                or row["output_sha256"] != expected
                or hashlib.sha256(row["payload"].encode()).hexdigest() != expected
            ):
                raise ValueError(f"Missing or changed {key} snapshot for replay #{rid}")
            args = json.loads(row["args_json"])
            tables.update(args.get("indexed_sources", []))
            if key == "original":
                query = {k:v for k,v in args.items() if k not in {"indexed_sources", "case_sources"}}
        imports = [
            dict(
                item, evidence_id=part["evidence_id"], partition_id=part["partition_id"]
            )
            for part in coverage
            for item in part["imports"]
            if item["table"].lower() in tables
        ]
        links.append(
            dict(
                pair,
                matches=pair["original_sha256"] == pair["replay_sha256"],
                imports=imports,
                query=query,
                tables=sorted(tables),
            )
        )
    return links


def _directory_gaps(db, case_id, groups):
    """Distinguish missing read outcomes from missing filesystem import records."""
    tables = {r[0] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN "
        "('directory_attempts','lab_attempt','lab_result')"
    )}
    sources = []
    if "directory_attempts" in tables:
        sources.append(
            "SELECT partition_id, started, command_json AS request, audit_id FROM directory_attempts"
        )
    if {"lab_attempt", "lab_result"} <= tables:
        # Older shared-reader trials used a separate result table.
        sources.append("""SELECT a.partition_id, a.started, a.request, r.audit AS audit_id
                          FROM lab_attempt a LEFT JOIN lab_result r ON r.attempt=a.id""")
    for source in sources:
        for row in db.execute(f"""
            SELECT p.evidence_id, p.id, d.started, d.request, l.id AS audit_id
            FROM ({source}) d JOIN partitions p ON p.id=d.partition_id
            JOIN evidence e ON e.evidence_id=p.evidence_id AND e.case_id=p.case_id
            LEFT JOIN audit_log l ON l.id=d.audit_id AND l.case_id=p.case_id
                AND l.evidence_id=p.evidence_id AND l.initiator='intake'
                AND l.tool_name IN ('fls','tsk_fs_fls')
            WHERE p.case_id=? AND e.status!='ingesting'
              AND (l.id IS NULL OR (l.tool_name='fls' AND l.exit_code=0))
            ORDER BY d.started
        """, (case_id,)):
            group = groups.get((row["evidence_id"], row["id"]))
            if group is None:
                continue
            target = "Directory"
            scan = False
            try:
                cmd = json.loads(row["request"])
            except (TypeError, ValueError):
                cmd = None
            if isinstance(cmd, dict):
                cmd = cmd.get("reference_command")
            if isinstance(cmd, list) and cmd[:1] == ["fls"]:
                if cmd[1:5] == ["-r", "-p", "-m", "/"]:
                    scan = True
                    target = "Filesystem scan"
                elif cmd[1:2] == ["-o"]:
                    if len(cmd) == 4:
                        target = "Root directory"
                    elif len(cmd) == 5 and re.fullmatch(r"[0-9]+(?:-[0-9]+){0,2}", str(cmd[4])):
                        target = f"Directory inode {cmd[4]}"
            if row["audit_id"] is not None:
                if scan and not any(
                    item["table"] == "filesystem_entries"
                    and item.get("parser_audit_id") == row["audit_id"]
                    for item in group["imports"]
                ):
                    group.setdefault("unconfirmed_indexes", []).append(
                        dict(audit_id=row["audit_id"], started=row["started"])
                    )
                continue
            group.setdefault("unfinished_reads", []).append(
                dict(target=target, started=row["started"])
            )


def partition_coverage(db, case_id, partitions):
    from app.triage import RULE_INPUTS

    # Compare like tables only. A column can reach the merged index from a
    # different device or from just one of several files in the same import.
    known = {}
    header_sets = []
    for table, fields in RULE_INPUTS.values():
        known.setdefault(table, {}).update({f.lower(): f for f in fields.split()})
    by_partition = {
        (p["evidence_id"], p["id"]): dict(
            evidence_id=p["evidence_id"],
            partition_id=p["id"],
            profile=p["profile"],
            imports=[],
            application_issues={},
        )
        for p in partitions
    }
    for row in db.execute(
        """SELECT id, evidence_id, tool_name, args_json, exit_code
        FROM audit_log WHERE case_id=? AND initiator='intake'
        AND tool_name IN ('index_csv','application_source') ORDER BY id""",
        (case_id,),
    ):
        try:
            args = json.loads(row["args_json"])
        except (ValueError, TypeError):
            continue
        if not isinstance(args, dict) or type(args.get("partition")) is not int:
            continue
        group = by_partition.get((row["evidence_id"], args["partition"]))
        if group is None:
            continue
        if row["tool_name"] == "application_source":
            reason = args.get("reason", "unknown")
            issues = group["application_issues"]
            issue = issues.setdefault(reason, dict(count=0, audit_id=row["id"]))
            issue["count"] += 1
            continue
        table = args.get("table")
        if not isinstance(table, str) or not re.fullmatch(
            r"[a-zA-Z_][a-zA-Z_0-9]*", table
        ):
            continue
        count = args.get("rows")
        item = dict(table=table, rows=count, audit_id=row["id"])
        if args.get("parser_audit_id"):
            item["parser_audit_id"] = args["parser_audit_id"]
        if args.get("parser_exit"):
            item["parser_exit"] = args["parser_exit"]
        columns = args.get("common_columns")
        if isinstance(columns, list) and (columns or args.get("variable_columns")):
            fields = known.setdefault(table.lower(), {})
            for name in columns + args.get("variable_columns", []):
                if isinstance(name, str) and name:
                    fields.setdefault(name.lower(), name)
            header_sets.append((item, fields, {c.lower() for c in columns if isinstance(c,str)}))
        if args.get("omitted") or args.get("rejected"):
            item.update(
                omitted=args.get("omitted", 0), rejected=args.get("rejected", 0)
            )
        if args.get("parser_exit"):
            status = "partial" if count else "parser_failed"
        elif (args.get("omitted") or args.get("rejected")) and not args.get("error"):
            status = "partial" if count else "no_output"
        elif row["exit_code"] or args.get("error"):
            status = "import_failed" if args.get("files") else "no_output"
        elif not args.get("files") or args.get("missing_headers"):
            status = "partial" if count else "no_output"
        elif type(count) is not int or columns is None:
            status = "unknown"
        else:
            status = "indexed" if count else "empty"
        item["status"] = status
        group["imports"].append(item)
    for item, fields, common in header_sets:
        missing = sorted(name for key, name in fields.items() if key not in common)
        if missing:
            item["missing_fields"] = missing
            if item["status"] in {"indexed", "empty"}:
                item["status"] = "partial"
    _directory_gaps(db, case_id, by_partition)
    for group in by_partition.values():
        if group["profile"] == "windows":
            recorded = {i["table"] for i in group["imports"]}
            group["unrecorded_triage_inputs"] = sorted(
                {table for table, _ in RULE_INPUTS.values()} - recorded
            )
    return list(by_partition.values())


def coverage(db, case_id, tables, partitions=()):
    refs = {}
    failures = []
    for row in db.execute(
        """SELECT id, initiator, exit_code, args_json FROM audit_log
        WHERE case_id=? AND (initiator='intake' AND exit_code!=0 OR args_json LIKE '%"indexed_sources"%')
        ORDER BY id""",
        (case_id,),
    ):
        if row["initiator"] == "intake":
            failures.append(row["id"])
        elif row["exit_code"] == 0:
            args = json.loads(row["args_json"])
            if not isinstance(args, dict):
                continue
            for table in args.get("indexed_sources", []):
                refs[table] = row["id"]
    return dict(
        intake_errors=failures,
        partitions=partition_coverage(db,case_id,partitions),
        sources=[
            dict(table=t, rows=tables.get(t), last_query=refs.get(t.lower()))
            for t in sorted(set(BASELINE) | tables.keys())
        ],
    )


def audit_detail(store, case, aid):
    with closing(store._open_sqlite(case)[1]) as db:
        cid = store._get_case_row(db)["id"]
        row = db.execute(
            "SELECT * FROM audit_log WHERE id=? AND case_id=?", (aid, cid)
        ).fetchone()
        if not row:
            raise FileNotFoundError(f"Audit #{aid} not found in this case")
        snapshot = None
        hash_matches = None
        if db.execute(
            "SELECT 1 FROM sqlite_master WHERE name='audit_results'"
        ).fetchone():
            saved = db.execute(
                "SELECT payload FROM audit_results WHERE audit_id=?", (aid,)
            ).fetchone()
            if saved:
                snapshot = json.loads(saved[0])
                if row["tool_name"] in (REPLAY - {"inspect_extracted_file"}) | {
                    "hash_and_identify_directory",
                    "file_search",
                    "volume_scan",
                    "search_disk",
                    "review_files",
                    "verify_image",
                    "export_files",
                }:
                    hash_matches = (
                        hashlib.sha256(saved[0].encode()).hexdigest()
                        == row["output_sha256"]
                    )
        if row["tool_name"] == "volume_metadata":
            # The intake event stores the complete derived record as its arguments.
            snapshot = json.loads(row["args_json"])
            hash_matches = (
                hashlib.sha256(row["args_json"].encode()).hexdigest()
                == row["output_sha256"]
            )
        if snapshot is None:
            for msg in db.execute(
                "SELECT tool_calls_json FROM messages WHERE case_id=? AND tool_calls_json IS NOT NULL",
                (cid,),
            ):
                for call in json.loads(msg[0]):
                    if call.get("audit_id") == aid:
                        snapshot = call.get("result")
                        break
                if snapshot is not None:
                    break
        args = json.loads(row["args_json"])
        file = db.execute(
            "SELECT id FROM extracted_files WHERE case_id=? AND audit_id=?", (cid, aid)
        ).fetchone()
        file_id = (
            file[0]
            if file
            else (args.get("extracted_file_id") if isinstance(args, dict) else None)
        )
        return dict(
            entry=dict(row),
            result=snapshot,
            hash_matches=hash_matches,
            file_id=file_id,
            replayable=row["tool_name"] in REPLAY
            and row["exit_code"] == 0
            and isinstance(args, dict),
        )


def reproduce(store, case, aid):
    return _replay(store, case, audit_detail(store, case, aid))


def _replay(store, case, original):
    if not original["replayable"]:
        raise ValueError("This operation cannot be reproduced in the review drawer")
    entry = original["entry"]
    args = json.loads(entry["args_json"])
    for key in ("indexed_sources", "normalized_prefix"):
        args.pop(key, None)
    if entry["tool_name"] == "query_artifacts":
        # Older audits used the host default. Do not reinterpret their date predicates.
        args.setdefault("utc", False)
    if entry["evidence_id"]:
        store = store.scoped(case, entry["evidence_id"])
    if "case_sources" in args:
        ids = [s["evidence_id"] for s in store.get_case_summary(case)["evidence"]]
        if args.pop("case_sources") != ids:
            raise ValueError(
                "Case sources have changed since this query. Run a new query instead."
            )
    result = getattr(store, entry["tool_name"])(case, initiator="human", **args)
    replay = audit_detail(store, case, result["audit_id"])
    current = replay["entry"]
    if (
        entry["tool_name"] in {"query_artifacts", "case_timeline"}
        and original["hash_matches"] is True
        and replay["hash_matches"] is True
    ):
        with closing(store._open_sqlite(case)[1]) as db, db:
            ensure_replays(db)
            db.execute(
                "INSERT INTO audit_replays VALUES (?,?,?,?)",
                (
                    current["id"],
                    entry["id"],
                    entry["output_sha256"],
                    current["output_sha256"],
                ),
            )
    return dict(
        result=result, matches=current["output_sha256"] == entry["output_sha256"]
    )


def minimum_rows(offset, count, truncated):
    # A request beyond the end gives no evidence that the skipped rows exist.
    return offset + count + int(truncated) if count else 0


def _page_preview(page, positions, other):
    """Keep exact indexed values as text, including integers beyond JS precision."""

    def text(value):
        return (
            value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        )

    rows = page["rows"]
    offset = page.get("offset", 0)
    return dict(
        offset=offset,
        count=len(rows),
        minimum_rows=minimum_rows(offset, len(rows), page["truncated"]),
        truncated=page["truncated"],
        sql_limited=page.get("paging_hint") == SQL_BOUND,
        columns=[name[:128] for name in page["columns"][:24]],
        more_columns=len(page["columns"]) > 24
        or any(len(name) > 128 for name in page["columns"]),
        records=[
            dict(
                position=offset + i + 1,
                values=[None if v is None else text(v)[:512] for v in rows[i][:24]],
                differences=[
                    j
                    for j, v in enumerate(rows[i][:24])
                    if i >= len(other["rows"])
                    or j >= len(other["columns"])
                    or page["columns"][j] != other["columns"][j]
                    or json.dumps(v) != json.dumps(other["rows"][i][j])
                ],
                clipped=any(len(text(v)) > 512 for v in rows[i][:24]),
            )
            for i in positions
            if i < len(rows)
        ],
    )


def check_citation(store, case, aid):
    """Replay SQL and timeline pages. Never treat a matching rerun as snapshot integrity."""
    original = audit_detail(store, case, aid)
    entry = original["entry"]
    info = dict(tool=entry["tool_name"], integrity=original["hash_matches"])
    if (
        entry["tool_name"] not in {"query_artifacts", "case_timeline"}
        or not original["replayable"]
    ):
        return dict(**info, status="manual")
    if original["hash_matches"] is not True:
        return dict(**info, status="untrusted")

    check = _replay(store, case, original)
    return _comparison(
        original, check["result"], check["result"]["audit_id"], check["matches"]
    )


def saved_comparison(store, case, finding_id, replay_id):
    """Read only the snapshots pinned when the examiner saved the decision."""
    with closing(store._open_sqlite(case)[1]) as db:
        cid = store._get_case_row(db)["id"]
        if not any(
            c["name"] == "replays_json"
            for c in db.execute("PRAGMA table_info(finding_reviews)")
        ):
            raise FileNotFoundError("No replay saved for this review")
        records = db.execute(
            """SELECT replays_json FROM finding_reviews
            JOIN findings ON findings.id=finding_reviews.finding_id
            WHERE finding_id=? AND case_id=?""",
            (finding_id, cid),
        )
        pair = next(
            (
                p
                for row in records
                for p in json.loads(row[0])
                if p["replay_id"] == replay_id
            ),
            None,
        )
    if not pair:
        raise FileNotFoundError("Replay not saved with this finding")
    original = audit_detail(store, case, pair["original_id"])
    replay = audit_detail(store, case, replay_id)
    for key, detail in (("original", original), ("replay", replay)):
        if (
            detail["hash_matches"] is not True
            or detail["entry"]["output_sha256"] != pair[key + "_sha256"]
        ):
            raise ValueError(f"Missing or changed {key} snapshot since review")
    comparison = _comparison(
        original,
        replay["result"],
        replay_id,
        pair["original_sha256"] == pair["replay_sha256"],
    )
    comparison["imports"] = pair.get("imports")
    comparison["query"] = pair.get("query")
    comparison["import_limitations"] = import_limits(comparison)
    comparison["limitations"] = comparison["import_limitations"] + row_limits(
        comparison
    )
    return comparison


def import_limits(comparison):
    """Derive scope facts independently of any claim or reviewer verdict."""
    facts = []
    for item in comparison.get("imports") or []:
        if item.get("missing_fields"):
            fields = ", ".join(item["missing_fields"])
            facts.append(
                f"{item['evidence_id']} p{item['partition_id']} {item['table']} import "
                f"#{item['audit_id']} lacks {fields} in at least one input. "
                "NULL cannot establish absence."
            )
    return facts


def row_limits(comparison):
    facts = []
    for name in ("saved", "current"):
        page = comparison.get(name)
        if page and page["truncated"]:
            label = (
                "Both queries"
                if comparison["status"] == "matched"
                else ("Original query" if name == "saved" else "Replay query")
            )
            facts.append(
                f"{label} returned at least {page['minimum_rows']} rows. "
                f"The saved page contains {page['count']}."
            )
    return facts


def _comparison(original, live, replay_id, matches):
    entry = original["entry"]
    saved = original["result"]
    info = dict(tool=entry["tool_name"], integrity=original["hash_matches"])

    if entry["tool_name"] == "case_timeline":
        from app.timeline import EVENT_FIELDS

        offset = json.loads(entry["args_json"]).get("offset", 0)

        def event_page(page):
            return dict(
                columns=list(EVENT_FIELDS),
                offset=offset,
                truncated=page["truncated"],
                rows=[[event.get(k) for k in EVENT_FIELDS] for event in page["events"]],
            )

        info["skipped"] = sorted(
            set(saved.get("skipped", []) + live.get("skipped", []))
        )
        saved, live = event_page(saved), event_page(live)
    before, after = saved["rows"], live["rows"]
    # Compare positions, not identities. A re-sort can change many positions.
    changed = [
        i
        for i in range(max(len(before), len(after)))
        if i >= len(before)
        or i >= len(after)
        or json.dumps(before[i]) != json.dumps(after[i])
    ]
    positions = changed[:3] or range(3)
    return dict(
        **info,
        status="matched" if matches else "changed",
        replay_id=replay_id,
        tables=json.loads(entry["args_json"]).get("indexed_sources", [])[:24],
        changed_positions=len(changed),
        saved=_page_preview(saved, positions, live),
        current=None if matches else _page_preview(live, positions, saved),
    )
