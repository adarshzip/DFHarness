"""Verification checks for application artifacts and evidence-scoped reads."""

from contextlib import closing
from app.review import TrackedQueries
import sqlite3
import shutil

import duckdb

from app.case_store import CaseStore
from app.forensic_queries import run_correlate_time_window, run_find_app_artifacts
from app.timeline import TimelineQuery, run


def test_application_events_and_time_window(tmp_path):
    path = tmp_path / "artifacts.duckdb"
    with duckdb.connect(str(path)) as db:
        db.execute("""CREATE TABLE browser_visits AS SELECT 'E001' evidence_id, 2 partition_id,
                   '19' visit_id, '2025-05-20T01:00:00Z' visit_utc, '/app/history' source_path,
                   '46' source_inode, 'example.net' url""")
        db.execute("""CREATE TABLE mail_messages AS SELECT 'E002' evidence_id, 3 partition_id,
                   '9' message_id, '2025-05-20T03:00:00+02:00' delivery_utc,
                   '2025-05-20T00:55:00Z' submit_utc, 'Example' subject""")
        db.execute("""CREATE TABLE application_databases AS SELECT 'E002' evidence_id,
                   3 partition_id,'/Data/Example App/state.sqlite' source_path,'actions' table_name""")
        db.execute("""CREATE TABLE srum_app_usage AS SELECT 'E002' evidence_id,
                   3 partition_id,'Example App' ExeInfo,'2025-05-20T01:00:00Z' TimeStamp""")
        matches = run_find_app_artifacts(db, "example app")
        assert (
            len(matches["application_databases"]) == len(matches["srum_app_usage"]) == 1
        )
        results = run_correlate_time_window(
            db, "2025-05-20T01:00:00Z", "2025-05-20T01:00:01Z"
        )
        assert results["browser_visits"][0]["visit_id"] == "19"
        assert results["mail_messages"][0]["message_id"] == "9"
        assert results["srum_app_usage"][0]["ExeInfo"] == "Example App"
    with closing(TrackedQueries(path)) as db:
        events = run(db, TimelineQuery(evidence_id="E001"))["events"]
        assert len(events) == 1 and "source_inode=46" in events[0]["reference"]
        assert {
            r["field"] for r in run(db, TimelineQuery(source="mail_messages"))["events"]
        } == {"delivery_utc", "submit_utc"}


def test_manual_sqlite_query_uses_registered_wal(tmp_path, monkeypatch):
    monkeypatch.setenv("DFHARNESS_CASES_DIR", str(tmp_path))
    case = tmp_path / "case"
    folder = case / "extracted" / "p1"
    folder.mkdir(parents=True)
    source = tmp_path / "live"
    db = sqlite3.connect(source)
    try:
        db.executescript(
            "PRAGMA journal_mode=WAL; CREATE TABLE t(v); PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO t VALUES (42);"
        )
        for suffix in ("", "-wal"):
            shutil.copyfile(str(source) + suffix, folder / ("store" + suffix))
    finally:
        db.close()
    with sqlite3.connect(case / "case.sqlite") as conn:
        conn.executescript("""
            CREATE TABLE cases (id TEXT);
            INSERT INTO cases VALUES ('cid');
            CREATE TABLE extracted_files(id INTEGER PRIMARY KEY,case_id TEXT,partition_id INTEGER,original_path TEXT,local_path TEXT);
            INSERT INTO extracted_files VALUES (1,'cid',1,'/db','/case/extracted/p1/store');
            INSERT INTO extracted_files VALUES (2,'cid',1,'/db-wal','/case/extracted/p1/store-wal');
        """)
    store = CaseStore()
    monkeypatch.setattr(
        store, "_log_audit", lambda *a, **kw: kw["args_obj"]["wal_file_id"]
    )
    snapshot = {p.name: p.read_bytes() for p in folder.iterdir()}
    result = store.query_extracted_sqlite("case", 1, "SELECT v FROM t")
    assert result["rows"] == [[42]]
    assert result["wal_file_id"] == result["audit_id"] == 2
    assert snapshot == {p.name: p.read_bytes() for p in folder.iterdir()}
