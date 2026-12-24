import errno
import sys
from contextlib import closing
from types import SimpleNamespace

import duckdb
import pytest

from dfworker import storage
from dfworker.audit import AuditedRunner
from dfworker.db import init_case_db
from dfworker.intake import run_intake


def test_low_space_before_registration(tmp_path, monkeypatch):
    image = tmp_path / "usb.img"
    image.write_bytes(b"fixture")
    folder = tmp_path / "case"
    monkeypatch.setattr(
        storage.shutil,
        "disk_usage",
        lambda path: SimpleNamespace(free=storage.MIN_FREE - 1),
    )
    with pytest.raises(OSError, match="256 MiB minimum"):
        run_intake(image, folder, "case")
    assert not (folder / "case.sqlite").exists()


@pytest.mark.parametrize("mode", ["stream", "parser"])
def test_tool_storage_failure_is_audited(tmp_path, monkeypatch, mode):
    with closing(init_case_db(tmp_path / "case.sqlite")) as db:
        db.execute("INSERT INTO cases VALUES ('c', 'Test', '2026', 'ingesting')")
        db.commit()
        runner = AuditedRunner(db, "c")
        runner.intake_dir = tmp_path
        output = tmp_path / "listing"
        if mode == "stream":

            def usage(path):
                size = output.stat().st_size if output.exists() else 0
                return SimpleNamespace(free=storage.MIN_FREE if size == 0 else 0)

            monkeypatch.setattr(storage.shutil, "disk_usage", usage)
            code = "import sys; sys.stderr.write('x'*200000); sys.stdout.buffer.write(b'a'*(36<<20))"
        else:
            code = "import sys; sys.exit('write: No space left on device')"
        with pytest.raises(OSError, match="insufficient storage") as exc:
            runner.run(
                "fixture",
                [sys.executable, "-c", code],
                stdout_to_file=output if mode == "stream" else None,
            )
        assert exc.value.errno == errno.ENOSPC
        assert db.execute("SELECT exit_code FROM audit_log").fetchone()[0] != 0
        if mode == "stream":
            assert output.stat().st_size == 32 << 20


def test_quota_and_duckdb_errors():
    assert storage.storage_failure(OSError(errno.EDQUOT, "quota"))
    assert storage.storage_failure(duckdb.IOException("No space left on device"))
    assert not storage.storage_failure(
        duckdb.ConversionException("No space left on device")
    )
    assert not storage.storage_failure(FileNotFoundError("Missing file"))
