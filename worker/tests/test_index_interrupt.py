"""Interrupt the actual DuckDB transaction in a disposable child process."""

import csv
import os
from pathlib import Path
import subprocess
import sys

import duckdb
import pytest

from dfworker.db import ingest_csv_to_duckdb


def append(folder, eid, pid):
    return ingest_csv_to_duckdb(
        folder / "artifacts.duckdb", "events", [folder / "events.csv"],
        append=True, evidence_id=eid, partition_id=pid,
    )


def interrupt(folder, phase):
    connect = duckdb.connect

    class Connection:
        def __init__(self, *args, **kwargs):
            self.db = connect(*args, **kwargs)

        def execute(self, sql, *args):
            if sql == "COMMIT" and phase == "before":
                os._exit(71)
            result = self.db.execute(sql, *args)
            if sql == "COMMIT" and phase == "after":
                os._exit(72)
            return result

        def close(self):
            self.db.close()

    duckdb.connect = Connection
    append(folder, "E002", 2)


if __name__ == "__main__":
    interrupt(Path(sys.argv[1]), sys.argv[2])


@pytest.mark.parametrize("phase,code", [("before", 71), ("after", 72)])
def test_interrupted_append(tmp_path, phase, code):
    source = tmp_path / "events.csv"
    source.write_text("Event\nsame\nsame\n")
    assert append(tmp_path, "E001", 1) == 2
    source.write_text("Event,Extra\nsame,a\nsame,a\n")
    child = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), str(tmp_path), phase],
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])},
        timeout=30,
    )
    assert child.returncode == code

    def rows():
        with duckdb.connect(str(tmp_path / "artifacts.duckdb"), read_only=True) as db:
            return db.execute("SELECT * FROM events ORDER BY ALL").fetchall()

    both = [("E001", 1, "same", None)] * 2 + [("E002", 2, "same", "a")] * 2
    if phase == "before":
        assert rows() == [("E001", 1, "same")] * 2
        assert append(tmp_path, "E002", 2) == 2
    assert rows() == both
    with pytest.raises(csv.Error, match="already indexed"):
        append(tmp_path, "E002", 2)
    assert rows() == both
    assert append(tmp_path, "E002", 3) == 2
    assert rows() == both + [("E002", 3, "same", "a")] * 2


def test_mismatched_filesystem_partition_rolls_back(tmp_path):
    source = tmp_path / "files.csv"
    source.write_text("partition_id,name\n1,a\n2,b\n")
    path = tmp_path / "artifacts.duckdb"
    with pytest.raises(csv.Error, match="requested partition"):
        ingest_csv_to_duckdb(path, "filesystem_entries", [source], True, "E001", 1)
    with duckdb.connect(str(path), read_only=True) as db:
        assert not db.execute("SHOW TABLES").fetchall()
