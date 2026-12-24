import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from dfworker import gaps, tools


def fat(length=4096000):
    block = bytearray(512)
    block[11:17] = bytes([0, 2, 8, 32, 0, 2])
    block[32:36] = length.to_bytes(4, "little")
    block[82:90] = b"FAT32   "
    block[510:] = b"\x55\xaa"
    return block


START = 116127744


class Runner:
    def __init__(self, block, fs=b"fat32\n", root_exit=0):
        self.conn = sqlite3.connect(":memory:")
        self.calls = []
        self.block = block
        self.fs = fs
        self.root_exit = root_exit

    def run(self, name, cmd):
        self.calls.append(cmd)
        code = 0
        if name == "mmls":
            out = b"""Units are in 512-byte sectors
001: ------- 0000000000 0000002047 0000002048 Unallocated
002: 000:000 0000002048 0116127743 0116125696 NTFS / exFAT (0x07)
003: ------- 0116127744 0120225791 0004098048 Unallocated"""
        elif name == "img_stat":
            out = b"Size of data in bytes: 61555605504"
        elif name == "img_cat":
            start, end = int(cmd[2]), int(cmd[4])
            assert 0 < start <= end < start + gaps.EDGE
            out = bytearray((end - start + 1) * 512)
            if start == START:
                out[:512] = self.block
                out[3072:3584] = self.block
        elif name == "fsstat":
            out = b"ntfs\n" if cmd[-2] == "2048" else self.fs
        else:
            assert name == "fls"
            code, out = self.root_exit, b""
        return SimpleNamespace(
            audit_id=len(self.calls), exit_code=code, stdout=bytes(out)
        )

    def record_custom(self, name, command, report, code, data, elapsed):
        assert name == "volume_scan" and json.loads(data) == report
        return 8


def test_unlisted_volume_with_backup():
    runner = Runner(fat())
    listed, extra = tools.discover_partitions(runner, Path("usb.E01"))
    assert listed.start_sector == 2048
    assert extra.slot == "unlisted" and extra.fs_type == "FAT32"
    assert extra.start_sector == START and extra.byte_offset == START * 512
    assert extra.length_sectors == 4096000
    saved = runner.conn.execute(
        "SELECT payload FROM audit_results WHERE audit_id=8"
    ).fetchone()
    report = json.loads(saved[0])
    assert report["confirmed"][0]["root_audit_id"] == 7
    assert report["gap_ranges"] == [
        {"start_sector": 0, "length_sectors": 2048},
        {"start_sector": START, "length_sectors": 4098048},
    ]
    assert len(report["windows"]) == 3 and all(w["complete"] for w in report["windows"])


@pytest.mark.parametrize(
    "runner",
    [
        Runner(fat(4098049)),
        Runner(fat(), b"ntfs"),
        Runner(fat(), root_exit=1),
        Runner(bytes(512)),
        Runner(b""),
    ],
)
def test_unconfirmed_not_registered(runner):
    assert len(tools.discover_partitions(runner, Path("usb.E01"))) == 1


def test_nonstandard_sector_size_is_skipped():
    runner = Runner(fat())
    assert (
        gaps.scan(runner, Path("usb"), [(START, START + 4098048)], [], 4096, 1)[1] == []
    )
    assert [cmd[0] for cmd in runner.calls] == ["img_stat"]


@pytest.mark.parametrize("fs", ["NTFS", "exFAT", "FAT16", "FAT12"])
def test_other_boot_geometries(fs):
    block = fat()
    block[82:90] = bytes(8)
    if fs == "NTFS":
        block[3:11] = b"NTFS    "
        block[40:48] = (4096).to_bytes(8, "little")
    elif fs == "exFAT":
        block[3:11] = b"EXFAT   "
        block[108] = 9
        block[72:80] = (4096).to_bytes(8, "little")
    else:
        block[54:62] = fs.encode().ljust(8)
        block[19:21] = (4096).to_bytes(2, "little")
    assert gaps.boot_geometry(block) == (fs, 4096)
    block[510:] = bytes(2)
    assert gaps.boot_geometry(block) is None


def test_scan_limits_logged(monkeypatch):
    monkeypatch.setattr(gaps, "MAX_PROBES", 1)
    monkeypatch.setattr(gaps, "MAX_GAPS", 1)
    runner = Runner(fat(), root_exit=1)
    ranges = [(START, START + 4098048), (START + 4098048, START + 4098050)]
    assert not gaps.scan(runner, Path("usb"), ranges, [], 512, 1)[1]
    saved = runner.conn.execute("SELECT payload FROM audit_results").fetchone()
    report = json.loads(saved[0])
    assert report["skipped_gaps"] == 1 and report["probe_limit_reached"]
    assert len(report["rejected"]) == 1


def test_deep_scan_interior_and_limit(monkeypatch):
    monkeypatch.setattr(gaps, "CHUNK", 2048)
    ranges = [(START - 4096, START + 4096)]

    def run(deep):
        runner = Runner(fat(1024))
        _, found = gaps.scan(runner, Path("disk"), ranges, [], 512, 1, deep=deep)
        return found, json.loads(
            runner.conn.execute("SELECT payload FROM audit_results").fetchone()[0]
        )

    assert not run(False)[0]
    found, report = run(True)
    assert [f["start_sector"] for f in found] == [START]
    assert report["gap_sectors"] == report["sectors_read"] == 8192
    monkeypatch.setattr(gaps, "MAX_WINDOWS", 2)
    found, report = run(True)
    assert not found and report["read_limit_reached"]
    assert report["sectors_read"] == 4096


def test_layout_warnings_and_raw_size():
    issues = []
    tools.parse_mmls_output("001: 000:000 1 9 8 Hidden NTFS (0x17)", issues=issues)
    assert len(issues) == 2
    runner = SimpleNamespace(
        run=lambda *args: SimpleNamespace(
            stdout=b"Size in bytes: 51200", exit_code=0, audit_id=5
        )
    )
    parts = [tools.PartitionInfo("0", 20, 10240, 70, "NTFS", "")]
    assert gaps.check_layout(runner, Path("disk"), parts, [(89, 101)], 512, issues) == (
        5,
        100,
    )
    assert any("overlaps" in issue for issue in issues)
    assert any("beyond" in issue for issue in issues)


def test_no_table_deep_scan_keeps_raw_fallback(tmp_path):
    path = tmp_path / "disk"
    path.write_bytes(bytes(512))

    class Raw(Runner):
        def run(self, name, cmd):
            res = super().run(name, cmd)
            if name == "mmls":
                res.exit_code = 1
            return res

    runner = Raw(fat())
    [part] = tools.discover_partitions(runner, path, deep_scan=True)
    assert part.start_sector == 0
    payload = runner.conn.execute("SELECT payload FROM audit_results").fetchone()[0]
    assert "Deep scan unavailable" in payload


@pytest.mark.parametrize("fs,offset", [("FAT12",39),("FAT16",39),("FAT32",67),("NTFS",72),("exFAT",100)])
def test_volume_serial(fs, offset):
    from dfworker.volume import identity

    block = fat()
    if fs == "NTFS":
        block[3:11] = b"NTFS    "
        block[40:48] = (4096).to_bytes(8, "little")
        block[76:80] = bytes.fromhex("78563412")
    elif fs == "exFAT":
        block[3:11] = b"EXFAT   "
        block[108] = 9
        block[72:80] = (4096).to_bytes(8, "little")
    else:
        if fs != "FAT32":
            block[82:90] = bytes(8)
            block[54:62] = fs.encode().ljust(8)
        block[offset - 1] = 0x29
        block[offset + 4 : offset + 15] = b"USB        "
    block[offset : offset + 4] = bytes.fromhex("56341200")
    item = identity(block, fs)
    assert item["volume_serial"] == "00123456"
    assert item["boot_label"] == ("USB" if fs.startswith("FAT") else None)
    if fs == "NTFS":
        assert item["boot_serial"] == "1234567800123456"
    assert identity(block[:510], fs) is None
    block[offset : offset + 4] = bytes(4)
    assert identity(block, fs) is None
