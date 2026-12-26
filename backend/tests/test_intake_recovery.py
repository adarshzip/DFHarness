"""Exercise real worker registration and commits around an abrupt process exit."""

import errno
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
        cmd = ["fls", "-r", "-p", "-m", "/", "-o", str(start), str(image)]
        attempt = runner.begin_directory(cmd, intake.utc_now_iso())
        aid = runner.record_custom("fls", "fixture", cmd, 0, path.read_bytes(), 0,
                                   directory_attempt=attempt)
        return SimpleNamespace(exit_code=0, audit_id=aid)

    def after_index(*args):
        if mode == "directory_crash":
            # Die during a real audited lookup, after filesystem rows committed.
            def stop(*a, **kw):
                os._exit(75)
            subprocess.run = stop
            intake.list_directory(args[0], args[4], 0, inode="42-144-1")
        if mode == "crash":
            os._exit(73)  # Child only. Bypass the worker's finally block.
        if mode == "status_write_blocked":
            # Fail the final transaction even though the worker detected ENOSPC.
            args[0].conn.execute("""CREATE TEMP TRIGGER block_failure BEFORE UPDATE ON intake_jobs
                BEGIN SELECT RAISE(ABORT, 'cannot record failure'); END""")
            raise OSError(errno.ENOSPC, "no space")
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

    if mode == "before_import_audit":
        ingest = intake.ingest_csv_to_duckdb

        def stop_after_commit(*args, **kwargs):
            ingest(*args, **kwargs)
            os._exit(76)

        intake.ingest_csv_to_duckdb = stop_after_commit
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
    marker = case / "Recovery" / f".storage-{job}"
    marker.write_bytes(f"storage-full-v1 {job} E002\n".encode())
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


def test_recover_storage_signal_after_status_write_failure(case, monkeypatch):
    job = child(case, "second", "status_write_blocked", 1)
    folder = case / "Recovery"
    marker = folder / f".storage-{job}"
    assert marker.is_file()
    monkeypatch.setattr("app.intake_jobs.subprocess.check_output",
                        lambda *a, **k: f"dfharness-intake-{job}\n")
    assert IntakeJobManager().get_job(job)["status"] == "running"
    assert marker.exists()
    monkeypatch.setattr("app.intake_jobs.subprocess.check_output", lambda *a, **k: "")
    # A second failed transaction must leave both the job and its signal retryable.
    with sqlite3.connect(folder / "case.sqlite") as db:
        db.execute("""CREATE TRIGGER block_recovery BEFORE UPDATE ON intake_jobs
                      BEGIN SELECT RAISE(ABORT, 'still unavailable'); END""")
    with pytest.raises(sqlite3.IntegrityError, match="still unavailable"):
        IntakeJobManager().get_job(job)
    assert marker.exists()
    with sqlite3.connect(folder / "case.sqlite") as db:
        assert db.execute("SELECT status FROM evidence WHERE evidence_id='E002'").fetchone() == (
            "ingesting",
        )
        db.execute("DROP TRIGGER block_recovery")
    for _ in range(2):
        recovered = IntakeJobManager().get_job(job)
        assert recovered["status"] == "failed"
        assert "insufficient storage" in recovered["error"]
        assert recovered["result"]["diagnostic"] == recovered["error"]
        assert recovered["result"]["status"] == "partial"
        assert not marker.exists()
    with sqlite3.connect(folder / "case.sqlite") as db:
        assert db.execute("SELECT failure FROM intake_jobs WHERE job_id=?", (job,)).fetchone() == (
            recovered["error"],
        )


def test_only_exact_storage_signal_is_accepted(tmp_path):
    from app.intake_jobs import _storage_signal

    job = str(uuid.uuid4())
    marker = tmp_path / f".storage-{job}"
    payload = f"storage-full-v1 {job} E002\n".encode()
    for invalid in (bytes(len(payload)), payload[:-1], payload + b"x",
                    payload.replace(b"E002", b"E001"),
                    payload.replace(job.encode(), str(uuid.uuid4()).encode())):
        marker.write_bytes(invalid)
        assert not _storage_signal(tmp_path, job, "E002")
    marker.unlink()
    assert not _storage_signal(tmp_path, job, "E002")
    other = tmp_path / "other"
    other.write_bytes(payload)
    marker.symlink_to(other)
    assert not _storage_signal(tmp_path, job, "E002")


def test_sqlite_full_after_listing_commit(case):
    job = child(case, "second", "sqlite_full", 1)
    assert not (case / "Recovery" / f".storage-{job}").exists()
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

def test_directory_crash_and_read_retry(case, monkeypatch):
    from app.agent.evidence import _warnings
    from dfworker.audit import AuditedRunner
    from dfworker.tools import list_directory

    job = child(case, "second", "directory_crash", 75)
    store = CaseStore()

    def report():
        return store.get_case_summary("Recovery")["coverage"]["partitions"]

    assert all(not p.get("unfinished_reads") for p in report())
    monkeypatch.setattr("app.intake_jobs.subprocess.check_output", lambda *a, **k: "")
    assert IntakeJobManager().get_job(job)["status"] == "failed"
    first, second = report()
    assert not first.get("unfinished_reads")
    assert second["evidence_id"] == "E002" and second["partition_id"] == 2
    gap, = second["unfinished_reads"]
    assert gap["target"] == "Directory inode 42-144-1" and gap["started"].endswith("Z")
    query = "SELECT evidence_id,name FROM filesystem_entries ORDER BY evidence_id"
    before = store.query_artifacts("Recovery", query)
    assert len(before["rows"]) == 2
    warnings = _warnings(store, "Recovery", before["audit_id"], None)
    assert any("E002 p2" in warning and "recorded outcome" in warning for warning in warnings)
    assert not any("E001 p1" in warning and "recorded outcome" in warning for warning in warnings)

    # A partial import cannot be appended again. A live read creates its own
    # audit entry and cannot silently complete the original intake attempt.
    child(case, "second", code=1)
    with sqlite3.connect(case / "Recovery" / "case.sqlite") as db:
        original = db.execute("SELECT * FROM directory_attempts").fetchall()
        cid = db.execute("SELECT id FROM cases").fetchone()[0]
        runner = AuditedRunner(db, cid, "human", "E002")
        monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(
            a[0], 0, stdout=b"r/r 55: file.txt\n", stderr=b""
        ))
        ids = [list_directory(runner, case / "second.img", 0, "42-144-1")[0].audit_id
               for _ in range(2)]
        assert ids[0] != ids[1]
        assert db.execute("SELECT * FROM directory_attempts").fetchall() == original
    assert report()[1]["unfinished_reads"] == [gap]
    assert store.query_artifacts("Recovery", query)["rows"] == before["rows"]

def test_committed_index_without_sqlite_audit(case, monkeypatch):
    job = child(case, "second", "before_import_audit", 76)
    monkeypatch.setattr("app.intake_jobs.subprocess.check_output", lambda *a, **k: "")
    assert IntakeJobManager().get_job(job)["status"] == "failed"
    store = CaseStore()
    for _ in range(2):
        first, second = store.get_case_summary("Recovery")["coverage"]["partitions"]
        assert not first.get("unconfirmed_indexes")
        assert not second.get("unfinished_reads")
        gap, = second["unconfirmed_indexes"]
        with sqlite3.connect(case / "Recovery" / "case.sqlite") as db:
            assert db.execute(
                "SELECT tool_name,evidence_id,exit_code FROM audit_log WHERE id=?",
                (gap["audit_id"],),
            ).fetchone() == ("fls", "E002", 0)
        assert store.query_artifacts(
            "Recovery", "SELECT evidence_id,name FROM filesystem_entries ORDER BY evidence_id"
        )["rows"] == [["E001", "/first.txt"], ["E002", "/second.txt"]]
        with pytest.raises(ValueError, match="already registered"):
            IntakeJobManager().start_job(str(case / "second.img"), "Recovery", add=True)


def test_disk_search_scope_and_media_checks(case, monkeypatch):
    import json

    from app.agent.tools import AgentToolkit
    from app.worker_bridge import WorkerBridge

    child(case, "second")
    calls = []

    def run(self, case_dir, cli_args, evidence_mounts):
        assert cli_args[0] == "search-disk"
        request = json.loads(cli_args[-1])
        calls.append((cli_args[-3], request, evidence_mounts))
        return dict(**request, hits=[], audit_id=11)

    monkeypatch.setattr(WorkerBridge, "_run_docker", run)
    args = dict(evidence_id="E002", term="résumé", encoding="utf-16be", start=7, length=100)
    url = "/api/cases/Recovery/files/search-disk"
    client = TestClient(app)
    assert client.post(url, json=args).status_code == 200
    kit = AgentToolkit("Recovery", CaseStore(), WorkerBridge())
    assert kit.execute("search_disk", args)["audit_id"] == 11
    assert [c[0] for c in calls] == ["human", "agent"]
    for _, request, mounts in calls:
        assert request == args
        assert "second.img" in str(mounts) and "first.img" not in str(mounts)
        assert "readonly" in str(mounts)
    for change in (dict(start=-1), dict(start=True), dict(length=0), dict(length=2**31 + 1),
                   dict(term=""), dict(encoding="ascii"), dict(image_path="/tmp/other")):
        assert client.post(url, json={**args, **change}).status_code == 422
        with pytest.raises(ValueError):
            kit.execute("search_disk", {**args, **change})
    auto = kit.execute("search_disk", {k: v for k, v in args.items() if k != "encoding"})
    assert auto["encoding"] == "common"
    assert calls[-1][1] == {**args, "encoding": "common"}
    (case / "second.img").write_bytes(b"changed")
    assert client.post(url, json=args).status_code == 400
    with pytest.raises(ValueError, match="original media"):
        kit.execute("search_disk", args)
    assert len(calls) == 3
