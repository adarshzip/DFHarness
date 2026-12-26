import hashlib
from contextlib import closing

import duckdb
import pytest
from dfworker.audit import AuditedRunner
from dfworker.db import init_case_db

from app.agent.tools import AgentToolkit
from app.case_store import CaseStore
from app.review import audit_detail, reproduce


def target(pid, read=True):
    return dict(
        evidence_id=f"E{pid:03}",
        partition_id=pid,
        inode="7",
        name="/test.txt",
        read_text=read,
    )


@pytest.fixture
def review(tmp_path, monkeypatch):
    monkeypatch.setenv("DFHARNESS_CASES_DIR", str(tmp_path))
    folder = tmp_path / "demo"
    (folder / "extracted").mkdir(parents=True)
    bodies = {
        1: b"x" * 2047 + "é".encode(),
        2: b"sample",
        3: b"invalid\xff",
        4: b"before",
    }
    with (
        closing(init_case_db(folder / "case.sqlite")) as db,
        db,
        duckdb.connect(str(folder / "artifacts.duckdb")) as index,
    ):
        db.execute("INSERT INTO cases VALUES ('case','demo','now','ready')")
        index.execute(
            "CREATE TABLE filesystem_entries(evidence_id VARCHAR,partition_id INTEGER, inode VARCHAR,name VARCHAR,mode VARCHAR,size_bytes BIGINT)"
        )
        for pid, body in bodies.items():
            eid = target(pid)["evidence_id"]
            db.execute(
                """INSERT INTO evidence(evidence_id,case_id,label,host_path,format,image_path,
                    image_sha256,image_size_bytes,created_at_utc,status)
                    VALUES (?,'case',?,'','synthetic','','',0,'now','ready')""",
                (eid, eid),
            )
            db.execute(
                """INSERT INTO partitions(case_id,evidence_id,profile,slot,start_sector,
                    byte_offset,length_sectors,fs_type,description)
                    VALUES ('case',?,'storage','0',0,0,1,'FAT12','Synthetic')""",
                (eid,),
            )
            index.execute(
                "INSERT INTO filesystem_entries VALUES (?,?,'7','/test.txt','r/r',?)",
                [eid, pid, len(body)],
            )
        index.execute(
            "INSERT INTO filesystem_entries VALUES ('E001',1,'8','/oversize','r/r',65537)"
        )

    class Bridge:
        calls = []

        def run_extract(self, case, pid, inode, name, initiator):
            self.calls.append(pid)
            body = bodies[pid]
            eid = target(pid)["evidence_id"]
            digest = hashlib.sha256(body).hexdigest()
            with closing(init_case_db(folder / "case.sqlite")) as db, db:
                aid = AuditedRunner(db, "case", initiator, eid).record_custom(
                    "icat", "icat", [], 0, body, 0
                )
                path = f"/case/extracted/{aid}"
                (folder / "extracted" / str(aid)).write_bytes(
                    body if pid != 4 else b"after!"
                )
                fid = db.execute(
                    """INSERT INTO extracted_files(case_id,partition_id,inode,original_path,local_path,sha256,size_bytes,file_type,audit_id)
                     VALUES ('case',?,?,?,?,?,?,'text',?)""",
                    (pid, inode, name, path, digest, len(body), aid),
                ).lastrowid
            return dict(
                extracted_file_id=fid, audit_id=aid, evidence_id=eid, sha256=digest
            )

    return AgentToolkit("demo", CaseStore(), Bridge())


def test_citations_and_mixed_outcomes(review):
    result = review.execute(
        "review_files", dict(files=[target(1), target(2, False), target(3), target(4)])
    )
    assert result["failed"] == 2 and result["exit_code"] == 1
    assert audit_detail(review.store, "demo", result["audit_id"])["hash_matches"]
    first, second, binary, changed = result["files"]
    assert first["text"] == "x" * 2047 and first["truncated"]
    assert reproduce(review.store, "demo", first["text_audit_id"])["matches"]
    assert (
        "text" not in second
        and second["sha256"] == hashlib.sha256(b"sample").hexdigest()
    )
    for failed in (binary, changed):
        assert failed["error"] and "text" not in failed
    assert all(row["extraction_audit_id"] for row in result["files"])


def test_selection_and_interruption(review):
    with pytest.raises(ValueError):
        review.execute("review_files", dict(files=[target(1)] * 11))
    with pytest.raises(ValueError):
        review.execute(
            "review_files", dict(files=[{**target(1), "read_text": "false"}])
        )
    review.interrupted = lambda: bool(review.bridge.calls)
    rows = review.execute(
        "review_files",
        dict(
            files=[
                {**target(1), "evidence_id": "E002"},
                {**target(1), "name": "/different"},
                {**target(1), "inode": "8", "name": "/oversize"},
                target(2),
                target(1),
            ]
        ),
    )["files"]
    assert review.bridge.calls == [2]
    assert all(row.get("error") for row in rows[:3])
    assert rows[3]["text"] == "sample" and not rows[3]["truncated"]
    assert "interruption" in rows[4]["error"]


def test_missing_media_does_not_hide_other_results(review, monkeypatch):
    original = review.bridge.run_extract

    def available(case, pid, *args, **kwargs):
        if pid == 1:
            raise ValueError("E001 requires the original media")
        return original(case, pid, *args, **kwargs)

    monkeypatch.setattr(review.bridge, "run_extract", available)
    result = review.execute("review_files", dict(files=[target(1), target(2)]))
    assert result["failed"] == 1
    first, second = result["files"]
    assert "original media" in first["error"] and "sha256" not in first
    assert second["text"] == "sample"
    assert audit_detail(review.store, "demo", result["audit_id"])["hash_matches"]
