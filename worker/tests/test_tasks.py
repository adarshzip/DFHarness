import json
from contextlib import closing

import duckdb
import pytest

from dfworker import tasks
from dfworker.audit import AuditedRunner
from dfworker.db import init_case_db


def test_boundaries_keep_offset_and_local_clock():
    for value, utc in [
        ("2025-11-02T01:30:00-04:00", "2025-11-02T05:30:00+00:00"),
        ("2025-11-02T01:30:00-05:00", "2025-11-02T06:30:00+00:00"),
        ("2025-11-02T01:30:00Z", "2025-11-02T01:30:00+00:00"),
    ]:
        assert tasks.boundary(value) == dict(
            raw=value, utc=utc, basis="explicit_offset"
        )
    assert tasks.boundary("2025-11-02T01:30:00")["utc"] is None
    assert tasks.boundary("2025-11-02T01:30:00+01:60")["basis"] == "invalid"
    assert tasks.boundary("2025-02-30T05:30:00")["basis"] == "invalid"


def test_definition_limits_and_source_isolation(tmp_path, monkeypatch):
    xml = b"""<Task><Triggers><LogonTrigger/><TimeTrigger>
        <StartBoundary>2025-11-02T01:30:00</StartBoundary></TimeTrigger></Triggers>
        <Settings><Enabled>false</Enabled></Settings><Actions>
        <Exec><Command>example.exe</Command></Exec><ComHandler><ClassId>abc</ClassId></ComHandler>
        </Actions></Task>"""
    monkeypatch.setattr(tasks, "MAX_FILES", 3)
    path = tmp_path / "artifacts.duckdb"
    with duckdb.connect(str(path)) as db:
        db.execute("""CREATE TABLE filesystem_entries(evidence_id VARCHAR, partition_id INTEGER,
                    name VARCHAR, inode VARCHAR, size_bytes BIGINT, mode VARCHAR)""")
        for n, name in enumerate(["A", "B", "C", "Microsoft/D", "Z (deleted)"]):
            db.execute(
                "INSERT INTO filesystem_entries VALUES ('E001',1,?,?,?,'r/r')",
                [
                    tasks.ROOT + name,
                    str(n),
                    [len(xml), 2, tasks.MAX_SIZE + 1, len(xml), len(xml)][n],
                ],
            )
        db.execute(
            "INSERT INTO filesystem_entries VALUES ('E002',1,?, '99',4,'r/r')",
            [tasks.ROOT + "0"],
        )
    seen = []

    def extract(inode, original, dest):
        seen.append(inode)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(xml if inode == "0" else b"xx")
        return True

    with closing(init_case_db(tmp_path / "case.sqlite")) as db:
        db.execute("INSERT INTO cases VALUES ('c','case','now','ready')")
        db.execute("""INSERT INTO evidence(evidence_id,case_id,label,host_path,format,image_path,
            image_sha256,image_size_bytes,created_at_utc,status) VALUES ('E001','c','','','','','',0,'now','ready')""")
        runner = AuditedRunner(db, "c", evidence_id="E001")
        assert not tasks.index_tasks(runner, path, 1, tmp_path, extract)
        assert seen == ["0", "1"]
        args = json.loads(
            db.execute(
                "SELECT args_json FROM audit_log WHERE tool_name='index_csv'"
            ).fetchone()[0]
        )
        assert (args["rows"], args["omitted"], args["rejected"]) == (1, 1, 2)
    with duckdb.connect(str(path), read_only=True) as db:
        rows = db.execute(
            "SELECT task_name,enabled,triggers,actions FROM task_definitions"
        ).fetchall()
        assert len(rows) == 1 and rows[0][:2] == (r"\A", "false")
        assert json.loads(rows[0][2])[1]["start"]["basis"] == "local_offset_unknown"
        assert json.loads(rows[0][3])[1]["class_id"] == "abc"


@pytest.mark.parametrize(
    "xml",
    [b"<!DOCTYPE Task><Task/>", b"<Unknown/>", b"<Task/>", b"a" * (tasks.MAX_SIZE + 1)],
)
def test_unusable_definitions(xml):
    with pytest.raises(ValueError):
        tasks.parse_task(xml, "x", "1")
