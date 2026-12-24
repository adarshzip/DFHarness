"""Exercise real worker registration and commits around an abrupt process exit."""

import os
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.case_store import CaseStore
from app.intake_jobs import IntakeJobManager
from app.main import app
from app.review import check_citation, saved_comparison


def run_worker(folder, name, mode):
    from dfworker import intake
    from dfworker.tools import PartitionInfo

    def listing(runner, image, start, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"0|/{name}.txt|3|r/rrwx|0|0|1|0|0|0|0\n")
        aid = runner.record_custom("fls", "fixture", {}, 0, path.read_bytes(), 0)
        return SimpleNamespace(exit_code=0, audit_id=aid)

    def after_index(*args):
        if mode == "crash":
            os._exit(73)  # Child only. Bypass the worker's finally block.
        if mode == "sqlite_full":
            db = args[0].conn
            pages = db.execute("PRAGMA page_count").fetchone()[0]
            db.execute(f"PRAGMA max_page_count={pages}")
            db.execute("CREATE TABLE overflow_fixture (payload BLOB)")
            db.execute("INSERT INTO overflow_fixture VALUES (zeroblob(1048576))")
            raise AssertionError("SQLite did not enforce page limit")
        if mode == "exception":
            raise RuntimeError("application parser interrupted")
        return mode != "incomplete"

    def discover(*args, **kwargs):
        if mode == "early":
            os._exit(74)
        return [PartitionInfo("0", 0, 0, 4096, "exFAT", "raw")]

    intake.discover_partitions = discover
    intake.list_bodyfile = listing
    intake.index_applications = after_index
    image = folder / (name + ".img")
    if not image.exists():
        image.write_text(name)
    intake.run_intake(image, folder / "Recovery", "Recovery", add=name != "first")


if __name__ == "__main__":
    run_worker(Path(sys.argv[1]), sys.argv[2], sys.argv[3])


def child(folder, name, mode="ok", code=0):
    job = str(uuid.uuid4())
    project = Path(__file__).resolve().parents[2]
    env = dict(
        os.environ,
        DFHARNESS_INTAKE_JOB=job,
        PYTHONPATH=os.pathsep.join(str(project / d) for d in ("backend", "worker")),
    )
    result = subprocess.run(
        [sys.executable, __file__, str(folder), name, mode],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == code, result.stderr
    return job


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("DFHARNESS_CASES_DIR", str(tmp_path))
    child(tmp_path, "first")
    return tmp_path


def test_reopen_after_second_source_crashes(case, monkeypatch):
    store = CaseStore()
    original = store.query_artifacts(
        "Recovery", "SELECT evidence_id,name FROM filesystem_entries"
    )["audit_id"]
    fid = store.create_finding("Recovery", "File", "Indexed", "Check", {}, [original])[
        "id"
    ]
    replay = check_citation(store, "Recovery", original)["replay_id"]
    store.update_finding_status(
        "Recovery", fid, "verified", "Read first listing", [replay]
    )
    before = saved_comparison(store, "Recovery", fid, replay)
    job = child(case, "second", "crash", 73)
    client = TestClient(app)
    url = "/api/cases/Recovery/summary"

    def unavailable(*a, **k):
        raise subprocess.TimeoutExpired("docker", 10)

    monkeypatch.setattr("app.intake_jobs.subprocess.check_output", unavailable)
    pending = client.get(url).json()
    assert pending["active_intake"]["job_id"] == job
    assert pending["case"]["status"] == "ingesting"
    monkeypatch.setattr(
        "app.intake_jobs.subprocess.check_output",
        lambda *a, **k: f"dfharness-intake-{job}\n",
    )
    assert client.get(url).json()["active_intake"]["job_id"] == job
    with pytest.raises(ValueError, match="already running"):
        IntakeJobManager().start_job(str(case / "second.img"), "Recovery", add=True)
    monkeypatch.setattr("app.intake_jobs.subprocess.check_output", lambda *a, **k: "")
    summary = client.get(url).json()
    assert "active_intake" not in summary
    assert summary["case"]["status"] == "partial"
    assert [e["status"] for e in summary["evidence"]] == ["ready", "partial"]
    assert summary["artifact_tables"]["filesystem_entries"] == 2
    assert client.get(url).json() == summary
    failed = IntakeJobManager().get_job(job)
    assert failed["status"] == "failed" and failed["result"]["evidence_id"] == "E002"
    with pytest.raises(ValueError, match="already registered"):
        IntakeJobManager().start_job(str(case / "second.img"), "Recovery", add=True)
    child(case, "third")
    reopened = CaseStore()
    assert reopened.get_case_summary("Recovery")["case"]["status"] == "partial"
    assert reopened.query_artifacts(
        "Recovery",
        "SELECT evidence_id,name FROM filesystem_entries ORDER BY evidence_id",
    )["rows"] == [
        ["E001", "/first.txt"],
        ["E002", "/second.txt"],
        ["E003", "/third.txt"],
    ]
    assert saved_comparison(reopened, "Recovery", fid, replay) == before
    decision = reopened.list_findings("Recovery")[0]
    assert (
        decision["status"] == "verified"
        and decision["reviews"][0]["note"] == "Read first listing"
    )
    with pytest.raises(ValueError, match="sources have changed"):
        check_citation(reopened, "Recovery", original)


def test_exception_and_completed_partial_are_distinct(case):
    job = child(case, "second", "exception", 1)
    failed = IntakeJobManager().get_job(job)
    assert (
        failed["status"] == "failed"
        and failed["error"] == "application parser interrupted"
    )
    assert failed["result"]["status"] == "partial"
    completed = IntakeJobManager().get_job(child(case, "third", "incomplete"))
    assert (
        completed["status"] == "completed"
        and completed["result"]["status"] == "partial"
    )


def test_early_crash_then_retry(case, monkeypatch):
    job = child(case, "second", "early", 74)
    monkeypatch.setattr("app.intake_jobs.subprocess.check_output", lambda *a, **k: "")
    assert IntakeJobManager().reconnect("Recovery") is None
    assert IntakeJobManager().get_job(job)["status"] == "failed"
    child(case, "second")
    with sqlite3.connect(case / "Recovery" / "case.sqlite") as db:
        assert db.execute(
            "SELECT status FROM evidence ORDER BY evidence_id"
        ).fetchall() == [("ready",), ("failed",), ("ready",)]
        assert db.execute(
            "SELECT evidence_id FROM partitions ORDER BY id"
        ).fetchall() == [("E001",), ("E003",)]


def test_worker_finishes_during_status_probe(case, monkeypatch):
    job = child(case, "second", "crash", 73)
    manager = IntakeJobManager()
    manager._jobs[job] = {"status": "failed", "error": "client disconnected"}

    def finished(*a, **kw):
        with sqlite3.connect(case / "Recovery" / "case.sqlite") as db:
            db.execute("UPDATE evidence SET status='ready' WHERE evidence_id='E002'")
            db.execute("UPDATE cases SET status='ready'")
        return ""

    monkeypatch.setattr("app.intake_jobs.subprocess.check_output", finished)
    assert manager.reconnect("Recovery") is None
    recovered = manager.get_job(job)
    assert recovered["status"] == "completed"
    assert recovered["result"]["status"] == "ready"
    assert not recovered["result"]["diagnostic"]


def test_sqlite_full_after_listing_commit(case):
    job = child(case, "second", "sqlite_full", 1)
    recovered = IntakeJobManager().get_job(job)
    assert recovered["status"] == "failed"
    assert "insufficient storage" in recovered["error"]
    assert recovered["result"]["status"] == "partial"
    summary = CaseStore().get_case_summary("Recovery")
    assert [e["status"] for e in summary["evidence"]] == ["ready", "partial"]
    assert summary["artifact_tables"]["filesystem_entries"] == 2
    with sqlite3.connect(case / "Recovery" / "case.sqlite") as db:
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    with pytest.raises(ValueError, match="already registered"):
        IntakeJobManager().start_job(str(case / "second.img"), "Recovery", add=True)


def test_media_changes_keep_index_but_block_live_access(case, monkeypatch):
    from app import media, workbench
    from app.worker_bridge import WorkerBridge

    child(case, "second")
    store = CaseStore()
    bridge = WorkerBridge()
    monkeypatch.setattr(bridge, "_run_docker", lambda **kw: True)

    def state():
        return [
            source["media_status"]
            for source in store.get_case_summary("Recovery")["evidence"]
        ]

    image = case / "first.img"
    original = image.stat()
    assert state() == ["available", "available"]
    image.rename(case / "moved.img")
    assert state() == ["unavailable", "available"]
    with pytest.raises(ValueError, match="original media"):
        bridge.run_list_dir("Recovery", 1)
    assert bridge.run_list_dir("Recovery", 2)
    assert store.query_artifacts("Recovery", "SELECT count(*) FROM filesystem_entries")[
        "rows"
    ] == [[2]]
    image.write_bytes(b"size changed")
    assert state()[0] == "changed"
    image.write_bytes(b"other")
    os.utime(image, ns=(original.st_atime_ns, original.st_mtime_ns + 2000000000))
    assert state()[0] == "verify"
    os.utime(image, ns=(original.st_atime_ns, original.st_mtime_ns))
    assert state()[0] == "verify"
    assert not workbench.verify(store, "Recovery", "E001")["matches"]
    assert state()[0] == "verify"
    with pytest.raises(ValueError, match="original media"):
        bridge.run_list_dir("Recovery", 1)
    image.write_bytes(b"first")
    assert workbench.verify(store, "Recovery", "E001")["matches"]
    assert state()[0] == "available"
    assert bridge.run_list_dir("Recovery", 1)
    real_digest = media.hashlib.file_digest

    def replace_during_read(stream, algorithm):
        result = real_digest(stream, algorithm)
        (case / "moved.img").replace(image)
        return result

    monkeypatch.setattr(media.hashlib, "file_digest", replace_during_read)
    result = workbench.verify(store, "Recovery", "E001")
    assert not result["matches"] and "changed during" in result["error"]
    assert state()[0] == "verify"


def test_legacy_source_requires_check_and_preserves_saved_review(case):
    from app import workbench

    store = CaseStore()
    aid = store.query_artifacts("Recovery", "SELECT name FROM filesystem_entries")[
        "audit_id"
    ]
    fid = store.create_finding("Recovery", "File", "Indexed", "Check", {}, [aid])["id"]
    rid = check_citation(store, "Recovery", aid)["replay_id"]
    store.update_finding_status("Recovery", fid, "verified", "Read listing", [rid])
    before = saved_comparison(store, "Recovery", fid, rid)
    with sqlite3.connect(case / "Recovery" / "case.sqlite") as db:
        db.execute("DROP TABLE source_metadata")

    def state():
        return store.get_case_summary("Recovery")["evidence"][0]["media_status"]

    assert state() == "verify"
    assert workbench.verify(store, "Recovery", "E001")["matches"]
    assert state() == "available"
    (case / "first.img").rename(case / "moved.img")
    assert state() == "unavailable"
    assert saved_comparison(store, "Recovery", fid, rid) == before
    assert store.list_findings("Recovery")[0]["status"] == "verified"
    (case / "moved.img").rename(case / "first.img")
    assert workbench.verify(store, "Recovery", "E001")["matches"]
    assert state() == "available"


def test_failed_split_member_cannot_be_cleared_by_first_file_hash(case):
    from app import workbench, segments
    from app.worker_bridge import WorkerBridge

    first = case / "disk.E01"
    first.write_bytes(b"first")
    second = case / "disk.E02"
    second.write_bytes(b"second")
    folder = case / "Recovery"
    with sqlite3.connect(folder / "case.sqlite") as db:
        db.execute(
            "UPDATE evidence SET host_path=?, image_path='/evidence/disk.E01'",
            (str(first),),
        )
    segments.save_manifest(folder, "E001", segments.manifest(first))
    store = CaseStore()

    def state():
        return store.get_case_summary("Recovery")["evidence"][0]["media_status"]

    assert workbench.verify(store, "Recovery", "E001")["matches"]
    assert state() == "available"
    second.rename(case / "moved.E02")
    assert state() == "unavailable"
    second.write_bytes(b"different")
    assert workbench.verify(store, "Recovery", "E001")["matches"]
    assert state() == "changed"
    with pytest.raises(ValueError, match="original media"):
        WorkerBridge()._load_evidence_mounts(folder, 1)
