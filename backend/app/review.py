"""Case-local evidence snapshots, review history, and conservative coverage."""

import hashlib
import json
import re
from contextlib import closing

import duckdb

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


def coverage(db, case_id, tables):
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
                    "verify_image",
                    "export_files",
                }:
                    hash_matches = (
                        hashlib.sha256(saved[0].encode()).hexdigest()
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
    original = audit_detail(store, case, aid)
    if not original["replayable"]:
        raise ValueError("This operation cannot be reproduced in the review drawer")
    entry = original["entry"]
    args = json.loads(entry["args_json"])
    for key in ("indexed_sources", "normalized_prefix"):
        args.pop(key, None)
    if entry["evidence_id"]:
        store = store.scoped(case, entry["evidence_id"])
    if "case_sources" in args:
        ids = [s["evidence_id"] for s in store.get_case_summary(case)["evidence"]]
        if args.pop("case_sources") != ids:
            raise ValueError(
                "Case sources have changed since this query. Run a new query instead."
            )
    result = getattr(store, entry["tool_name"])(case, initiator="human", **args)
    current = audit_detail(store, case, result["audit_id"])["entry"]
    return dict(
        result=result, matches=current["output_sha256"] == entry["output_sha256"]
    )
