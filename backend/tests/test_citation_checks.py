"""Check evidence replay independently of the model and chat history."""

import sqlite3
import duckdb
import pytest

from app.case_store import CaseStore
from app.lab_triage import seed
from app.review import check_citation


@pytest.fixture
def index(tmp_path, monkeypatch):
    monkeypatch.setenv("DFHARNESS_CASES_DIR", str(tmp_path))
    path = tmp_path / "Review"
    seed(path)
    return CaseStore(), path


def test_two_page_review(index):
    store, path = index
    sql = "SELECT evidence_id,partition_id,LastRun,FullPath FROM prefetch_entries ORDER BY evidence_id"
    ids = [
        store.query_artifacts("Review", sql, limit=1, offset=i)["audit_id"]
        for i in range(2)
    ]
    finding = store.create_finding("Review", "Runs", "Two days", "Compare", {}, ids)
    with duckdb.connect(str(path / "artifacts.duckdb")) as db:
        db.execute(
            "UPDATE prefetch_entries SET LastRun='2025-01-09' WHERE evidence_id='E002'"
        )
    first, second = [check_citation(store, "Review", aid) for aid in ids]
    assert first["status"] == "matched" and first["current"] is None
    assert first["saved"]["records"][0]["values"] == [
        "E001",
        "1",
        "2025-01-01T00:00:00",
        None,
    ]
    assert first["saved"]["truncated"]
    assert second["status"] == "changed" and second["integrity"] is True
    assert second["current"]["records"][0]["differences"] == [2]
    assert second["tables"] == ["prefetch_entries"]
    assert second["saved"]["records"][0]["position"] == 2
    assert second["saved"]["records"][0]["values"][2] == "2025-01-02T00:00:00"
    assert second["current"]["records"][0]["values"][2] == "2025-01-09T00:00:00"
    assert len(set(ids + [first["replay_id"], second["replay_id"]])) == 4
    assert store.list_findings("Review")[0]["status"] == "unverified"
    store.update_finding_status(
        "Review", finding["id"], "rejected", "Timestamp changed"
    )
    reopened = CaseStore().list_findings("Review")[0]
    assert reopened["reviews"][-1]["note"] == "Timestamp changed"
    assert reopened["audit_ids"] == ids


def test_manual_and_damaged_citations(index):
    store, path = index
    aid = store.query_artifacts("Review", "SELECT 1")["audit_id"]
    with sqlite3.connect(path / "case.sqlite") as db:
        manual = db.execute(
            "SELECT id FROM audit_log WHERE initiator='intake' LIMIT 1"
        ).fetchone()[0]
        db.execute("UPDATE audit_results SET payload='{}' WHERE audit_id=?", (aid,))
    assert check_citation(store, "Review", manual)["status"] == "manual"
    result = check_citation(store, "Review", aid)
    assert result["status"] == "untrusted" and result["integrity"] is False
    with sqlite3.connect(path / "case.sqlite") as db:
        db.execute("DELETE FROM audit_results WHERE audit_id=?", (aid,))
        assert db.execute("SELECT max(id) FROM audit_log").fetchone()[0] == aid
    assert check_citation(store, "Review", aid)["status"] == "untrusted"


def test_row_positions_and_preview_limits(index):
    store, path = index
    sql = "SELECT evidence_id,9007199254740993,repeat('a',600) FROM prefetch_entries ORDER BY LastRun"
    aid = store.query_artifacts("Review", sql)["audit_id"]
    with duckdb.connect(str(path / "artifacts.duckdb")) as db:
        db.execute(
            "UPDATE prefetch_entries SET LastRun='2021-01-01' WHERE evidence_id='E002'"
        )
    diff = check_citation(store, "Review", aid)
    assert diff["changed_positions"] == 2
    record = diff["saved"]["records"][0]
    assert record["clipped"] and record["values"] == [
        "E001",
        "9007199254740993",
        "a" * 512,
    ]
    with duckdb.connect(str(path / "artifacts.duckdb")) as db:
        db.execute("DELETE FROM prefetch_entries WHERE evidence_id='E002'")
    diff = check_citation(store, "Review", aid)
    assert diff["saved"]["records"][0]["position"] == 2
    assert diff["current"]["records"] == []
    assert diff["current"]["count"] == 1


def test_mixed_finding_timeline_source_lookup(index):
    from app.review import reproduce

    store, path = index
    with duckdb.connect(str(path / "artifacts.duckdb")) as db:
        db.execute("""CREATE TABLE browser_downloads AS
        SELECT 'E001' evidence_id,1 partition_id, i download_id,
        '2025-01-02T03:04:05-05:00' start_time_utc, 'name' || i target_path
        FROM range(3) t(i)""")
    sql = store.query_artifacts("Review", "SELECT count(*) FROM browser_downloads")
    page = store.case_timeline("Review", source="browser_downloads", offset=1, limit=1)
    ids = [sql["audit_id"], page["audit_id"]]
    store.create_finding("Review", "Downloads", "Second event", "Check time", {}, ids)
    with duckdb.connect(str(path / "artifacts.duckdb")) as db:
        db.execute(
            "UPDATE browser_downloads SET start_time_utc='2025-01-02T08:04:05Z' WHERE download_id=1"
        )
    same, diff = [check_citation(store, "Review", aid) for aid in ids]
    assert same["status"] == "matched" and diff["status"] == "changed"
    saved = diff["saved"]
    record = saved["records"][0]
    assert record["position"] == 2 and saved["offset"] == 1
    assert record["differences"] == [saved["columns"].index("original")]
    assert "2025-01-02T08:04:05.000000Z" in record["values"]
    assert store.timeline_record("Review", ids[1], 0)["rows"] == []
    hit = store.timeline_record("Review", diff["replay_id"], 0)
    assert hit["rows"][0][hit["columns"].index("download_id")] == "1"
    assert reproduce(store, "Review", hit["audit_id"])["matches"]
    for aid, i in [(ids[0], 0), (ids[1], -1), (ids[1], 1)]:
        with pytest.raises(ValueError):
            store.timeline_record("Review", aid, i)
    with sqlite3.connect(path / "case.sqlite") as db:
        db.execute("UPDATE audit_results SET payload='{}' WHERE audit_id=?", (ids[1],))
    with pytest.raises(ValueError, match="verified"):
        store.timeline_record("Review", ids[1], 0)


def test_timeline_ambiguous_match_and_scope(index):
    store, path = index
    with duckdb.connect(str(path / "artifacts.duckdb")) as db:
        db.execute("""CREATE TABLE browser_visits AS SELECT
        CASE WHEN i<3 THEN 'E001' ELSE 'E002' END evidence_id,
        1 partition_id, '2025-03-04' visit_utc, repeat('x',2050) url
        FROM range(4) t(i)""")
    page = store.case_timeline("Review", source="browser_visits")
    many = store.timeline_record("Review", page["audit_id"], 0)
    assert many["truncated"] and many["shortened"] and len(many["rows"]) == 2
    single = store.timeline_record("Review", page["audit_id"], 3)
    assert len(single["rows"]) == 1 and single["rows"][0][0] == "E002"


def test_historical_comparison_after_reopen(index):
    from app.export.exporter import build_export_bundle
    from app.review import saved_comparison

    store, path = index
    aid = store.query_artifacts("Review", "SELECT count(*) FROM prefetch_entries")[
        "audit_id"
    ]
    tid = store.case_timeline("Review", source="evtx_records", limit=1)["audit_id"]
    fid = store.create_finding("Review", "Two rows", "Check", "Assess", {}, [aid, tid])[
        "id"
    ]
    with sqlite3.connect(path / "case.sqlite") as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS finding_reviews(finding_id INTEGER,timestamp_utc TEXT,status TEXT,note TEXT)"
        )
        db.execute(
            "INSERT INTO finding_reviews VALUES (?,?,?,?)",
            (fid, "2025", "unverified", "legacy"),
        )
    assert store.list_findings("Review")[0]["reviews"][0]["replays"] == []
    with duckdb.connect(str(path / "artifacts.duckdb")) as db:
        db.execute("DELETE FROM prefetch_entries WHERE evidence_id='E002'")
    ids = [check_citation(store, "Review", i)["replay_id"] for i in (aid, tid)]
    store.update_finding_status("Review", fid, "rejected", "Missing row", ids)
    with duckdb.connect(str(path / "artifacts.duckdb")) as db:
        db.execute("DELETE FROM prefetch_entries")
    later = check_citation(store, "Review", aid)["replay_id"]
    store.update_finding_status("Review", fid, "verified", "New assessment", [later])
    store.clear_messages("Review")
    reopened = CaseStore()
    unrelated = reopened.query_artifacts("Review", "SELECT 999")["audit_id"]
    bundle = build_export_bundle(reopened, "Review")
    reviews = bundle["findings"][0]["reviews"]
    assert [r["note"] for r in reviews] == ["New assessment", "Missing row", "legacy"]
    assert [p["matches"] for p in reviews[1]["replays"]] == [False, True]
    assert unrelated not in {a["id"] for a in bundle["command_manifest"]}
    assert {aid, tid, *ids, later} <= {a["id"] for a in bundle["command_manifest"]}
    (path / "artifacts.duckdb").rename(path / "offline")
    # Later edits to the live intake log must not silently refresh historical coverage.
    with sqlite3.connect(path / "case.sqlite") as db:
        db.execute("UPDATE audit_log SET args_json='{}' WHERE tool_name='index_csv'")
    old = saved_comparison(reopened, "Review", fid, ids[0])
    assert old["query"]["sql"] == "SELECT count(*) FROM prefetch_entries"
    assert any("E001" in fact and "FullPath" in fact for fact in old["limitations"])
    assert old["saved"]["records"][0]["values"] == ["2"]
    assert old["current"]["records"][0]["values"] == ["1"]
    assert saved_comparison(reopened, "Review", fid, ids[1])["status"] == "matched"
    assert saved_comparison(reopened, "Review", fid, later)["current"]["records"][0][
        "values"
    ] == ["0"]
    with pytest.raises(FileNotFoundError):
        saved_comparison(reopened, "Review", fid + 1, later)
    with sqlite3.connect(path / "case.sqlite") as db:
        db.execute("UPDATE audit_results SET payload='{}' WHERE audit_id=?", (ids[0],))
    with pytest.raises(ValueError, match="snapshot"):
        saved_comparison(reopened, "Review", fid, ids[0])


def test_invalid_replay_cannot_change_finding(index):
    store, path = index
    a, b = [store.query_artifacts("Review", "SELECT 1")["audit_id"] for _ in range(2)]
    fid = store.create_finding("Review", "Test", "One", "Two", {}, [a])["id"]
    r, s = [check_citation(store, "Review", i)["replay_id"] for i in [a, b]]
    for invalid in ([a], [b], [s], [r, r], [r, s], [True]):
        with pytest.raises(ValueError):
            store.update_finding_status("Review", fid, "verified", "Invalid", invalid)
    with sqlite3.connect(path / "case.sqlite") as db:
        db.execute("DELETE FROM audit_results WHERE audit_id=?", (a,))
    with pytest.raises(ValueError, match="snapshot"):
        store.update_finding_status("Review", fid, "verified", "Damaged", [r])
    finding = store.list_findings("Review")[0]
    assert finding["status"] == "unverified" and finding["reviews"] == []
