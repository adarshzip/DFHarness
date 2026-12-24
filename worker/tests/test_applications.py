"""Application store tests use generated data unrelated to any lab case."""

import csv
import sqlite3
import shutil
from types import SimpleNamespace

import duckdb
import pytest

from dfworker import applications, intake
from dfworker.audit import AuditedRunner
from dfworker.tools import PartitionInfo


def test_secondary_profile_visits_include_wal(tmp_path):
    db = tmp_path / "History"
    live = sqlite3.connect(db)
    try:
        live.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT,last_visit_time INTEGER);
            CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER,visit_time INTEGER,from_visit INTEGER, transition INTEGER);
            INSERT INTO urls VALUES(1,'https://example.org','repeat',13336801200000002);
            INSERT INTO visits VALUES(11,1,13336801200000001,0,1);
            PRAGMA wal_checkpoint(TRUNCATE);
            INSERT INTO visits VALUES(12,1,13336801200000002,11,2);
        """)
        rows = list(
            applications.sqlite_rows(db, "/home/test/.config/vivaldi/Profile 7/History")
        )
        events = [r for t, r in rows if t == "browser_visits"]
        assert len(events) == 2
        assert events[1][:4] == ("Vivaldi", "test", "Profile 7", 12)
        assert events[1][6].endswith(".000002Z")
        assert events[1][7:] == (11, 2)
        assert len([1 for t, _ in rows if t == "browser_history"]) == 1
    finally:
        live.close()


@pytest.mark.parametrize(
    "ddl,expected",
    [
        (
            """CREATE TABLE moz_places(id,url,title);
    CREATE TABLE moz_historyvisits(id,place_id,visit_date);
    INSERT INTO moz_historyvisits VALUES(3,77,1000001);""",
            "1970-01-01T00:00:01.000001Z",
        ),
        (
            """CREATE TABLE history_items(id,url);
    CREATE TABLE history_visits(id,history_item,visit_time);
    INSERT INTO history_visits VALUES(3,77,1.25);""",
            "2001-01-01T00:00:01.250000Z",
        ),
    ],
)
def test_orphan_visits_and_epoch(tmp_path, ddl, expected):
    f = tmp_path / "unknown.db"
    with sqlite3.connect(f) as db:
        db.executescript(ddl)
    visits = [
        r
        for t, r in applications.sqlite_rows(f, "/unknown.db")
        if t == "browser_visits"
    ]
    assert len(visits) == 1
    assert visits[0][4] is None and visits[0][6] == expected


def test_mail_only_headers_and_dates(tmp_path):
    eml = tmp_path / "a.eml"
    content = b"From: example@example.org\nTo: person@example.net\nSubject: 001\nDate: Tue, 2 Apr 2024 09:30:00 +0530\n\nBODY MUST NOT APPEAR\n"
    eml.write_bytes(content)
    out = tmp_path / "out"
    assert applications.export("eml", eml, "/a.eml", "0003", out) == {
        "mail_messages": 1
    }
    data = (out / "mail_messages.csv").read_text()
    assert "BODY" not in data
    row = next(csv.DictReader(data.splitlines()))
    assert row["subject"] == "001" and row["source_inode"] == "0003"
    assert row["header_date_utc"] == "2024-04-02T04:00:00Z"
    assert row["delivery_utc"] == row["submit_utc"] == ""
    box = tmp_path / "group.mbox"
    box.write_bytes(
        (b"From postmaster Tue Apr  2 10:00:00 2024\n" + content + b"\n") * 2
    )
    assert [r[-1] for _, r in applications.mbox_rows(box, str(box))] == [0, 1]


def test_storage_intake_and_parser_isolation(tmp_path, monkeypatch):
    sources = {
        "4": ("/portable/A.db", tmp_path / "db"),
        "5": ("/portable/m.eml", tmp_path / "mail"),
        "6": ("/broken.sqlite", tmp_path / "bad"),
        "7": ("/other.db (deleted)", tmp_path / "missing"),
    }
    with sqlite3.connect(sources["4"][1]) as db:
        db.executescript(
            "CREATE TABLE Activity(Id,AppId,ActivityType,StartTime,EndTime); INSERT INTO Activity VALUES(x'0102','Example',5,1700000000,1700000001);"
        )
    sources["5"][1].write_text("From: a@example.org\nSubject: 001\n\nprivate body")
    sources["6"][1].write_bytes(b"bad format")
    disk = tmp_path / "disk.img"
    disk.write_bytes(b"foo")

    def listing(runner, image, sector, output):
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            "".join(
                f"0|{name}|{ino}|r/rrwx|0|0|{path.stat().st_size if path.exists() else 1}|0|0|0|0\n"
                for ino, (name, path) in sources.items()
            )
        )
        aid = runner.record_custom("fls", "fixture", {}, 0, output.read_bytes(), 0)
        return SimpleNamespace(exit_code=0, audit_id=aid)

    old = AuditedRunner.run

    def run(self, tool, cmd, **kwargs):
        if tool == "icat":
            shutil.copyfile(sources[cmd[-1]][1], kwargs["stdout_to_file"])
            return SimpleNamespace(exit_code=0)
        return old(self, tool, cmd, **kwargs)

    monkeypatch.setattr(AuditedRunner, "run", run)
    monkeypatch.setattr(
        intake,
        "discover_partitions",
        lambda *a, **k: [PartitionInfo("0", 0, 0, 4096, "FAT32", "test")],
    )
    monkeypatch.setattr(intake, "list_bodyfile", listing)
    case = tmp_path / "example"
    res = intake.run_intake(disk, case, "example")
    assert res["status"] == "partial"
    with duckdb.connect(str(case / "artifacts.duckdb"), read_only=True) as db:
        assert db.execute(
            "SELECT evidence_id,partition_id,source_inode,subject FROM mail_messages"
        ).fetchall() == [("E001", 1, "5", "001")]
        assert db.execute("SELECT activity_id FROM windows_activity").fetchall() == [
            ("0102",)
        ]
        assert db.execute("SELECT count(*) FROM application_sources").fetchone() == (3,)
        assert db.execute(
            "SELECT status FROM application_sources WHERE source_inode='6'"
        ).fetchone() == ("unrecognized",)
    assert not list(case.rglob("store"))


def test_outlook_classes_are_separate(monkeypatch, tmp_path):
    import sys

    def item(kind, key):
        prop = SimpleNamespace(entry_type=0x001A, value_type=31, data_as_string=kind)
        return SimpleNamespace(
            record_sets=[SimpleNamespace(entries=[prop])],
            identifier=key,
            subject="example",
            creation_time=None,
            modification_time=None,
            client_submit_time=None,
            delivery_time=None,
            sender_name="",
            recipients=None,
            transport_headers="From: sender@example.net\nTo: destination@example.org\n",
        )

    folder = SimpleNamespace(
        name="mixed",
        identifier=42,
        sub_folders=[],
        sub_messages=[
            item("IPM.Note.Custom", 1),
            item("IPM.Appointment", 2),
            item("IPM.Contact", 3),
        ],
    )
    reader = SimpleNamespace(
        open=lambda path: None, close=lambda: None, root_folder=folder
    )
    monkeypatch.setitem(sys.modules, "pypff", SimpleNamespace(file=lambda: reader))
    records = list(
        applications.outlook_rows(tmp_path / "portable.pst", "/portable.pst")
    )
    assert [t for t, _ in records] == [
        "mail_messages",
        "outlook_items",
        "outlook_items",
    ]
    assert records[0][1][2:4] == ("sender@example.net", "destination@example.org")
