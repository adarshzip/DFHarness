"""Cross-check the USB exercise without the worker or the generator's file records."""

import hashlib
from datetime import datetime, timezone

import pytest

from app.lab_transfer import generate


def read_root(path):
    raw = path.read_bytes()
    sector_size = int.from_bytes(raw[11:13], "little")
    assert sector_size == 512 and raw[13] == 1
    first_root = int.from_bytes(raw[14:16], "little") + raw[16] * int.from_bytes(
        raw[22:24], "little"
    )
    entries = int.from_bytes(raw[17:19], "little")
    data_start = first_root * sector_size + entries * 32
    files = {}
    for pos in range(first_root * sector_size, data_start, 32):
        entry = raw[pos : pos + 32]
        if not entry[0]:
            break
        name = entry[:8].decode().strip() + "." + entry[8:11].decode().strip()
        cluster = int.from_bytes(entry[26:28], "little")
        size = int.from_bytes(entry[28:32], "little")
        assert name not in files and 0 < size <= 512
        start = data_start + (cluster - 2) * sector_size
        files[name] = raw[start : start + size]
    return files, raw[39:43][::-1].hex().upper()


def test_independent_transfer_evidence(tmp_path):
    generate(tmp_path)
    with pytest.raises(FileExistsError):
        generate(tmp_path)
    images = tmp_path / "images"
    assert sorted(p.name for p in images.iterdir()) == ["desk.img", "usb.img"]
    desk, host_serial = read_root(images / "desk.img")
    usb, volume = read_root(images / "usb.img")
    assert host_serial != volume
    assert desk["BIDS.CSV"] == usb["APRIL.CSV"]
    assert desk["FORM.TXT"] == usb["FORM.TXT"]
    assert len(desk["RATES.CSV"]) == len(usb["RATES.CSV"])
    assert desk["RATES.CSV"] != usb["RATES.CSV"]
    host = desk["HOST.LOG"].decode().splitlines()
    jobs = desk["JOBS.LOG"].decode().splitlines()
    stage = usb["STAGE.LOG"].decode().splitlines()
    assert all(volume in line for line in [host[2], host[-1], jobs[-1], stage[0]])
    assert "C:/BIDS.CSV -> G:/APRIL.CSV" in jobs[1] and "result=completed" in jobs[-1]
    assert "installed=/FORM.TXT" in stage[1]
    offset = host[0].split("offset=")[1]
    date = host[0].split("date=")[1].split()[0]
    observed = (
        [stage[0].split()[0]]
        + [date + "T" + line.split()[0] + offset for line in host[1:]]
        + [line.split()[0] for line in jobs[1:]]
    )
    utc = sorted(
        datetime.fromisoformat(t).astimezone(timezone.utc).strftime("%H:%M:%S")
        for t in observed
    )
    key = (tmp_path / "timeline.txt").read_text().splitlines()[1:]
    assert utc == [line.split()[0] for line in key[:-1]]
    assert key[-1].startswith("15:17:00")
    for body in [*desk.values(), *usb.values()]:
        assert b"Morgan" not in body and b"15:17" not in body and b"10:17" not in body
    for name, digest in [
        (
            "desk.img",
            "9258cbe6bc895deb92a7b338c46f24a71eac81f2f8c157f4dc6cb84888a808ee",
        ),
        ("usb.img", "3d5fbfadb4606b90d7015890c13b200e1d7fe9e3236a7e1a2fe181e8022467be"),
    ]:
        assert hashlib.sha256((images / name).read_bytes()).hexdigest() == digest


def test_exchange_timeline_and_partial_destination(tmp_path):
    from app.lab_exchange import generate as exchange

    exchange(tmp_path)
    with pytest.raises(FileExistsError):
        exchange(tmp_path)
    images = tmp_path / "images"
    assert sorted(p.name for p in images.iterdir()) == ["card.img", "kiosk.img"]
    card, serial = read_root(images / "card.img")
    kiosk, other = read_root(images / "kiosk.img")
    assert serial != other
    assert card["COUNTS.CSV"] == kiosk["LOCAL.CSV"]
    assert card["ROSTER.TXT"] != kiosk["ROSTER.TXT"]
    assert len(card["ROSTER.TXT"]) == len(kiosk["ROSTER.TXT"])
    jobs = kiosk["QUEUE.LOG"].decode().splitlines()
    port = kiosk["PORT.LOG"].decode().splitlines()
    assert all(serial in line for line in [jobs[0], port[2], port[-1]])
    assert "source=R:/COUNTS.CSV target=C:/LOCAL.CSV" in jobs[1]
    assert "id=83 completed" in jobs[2]
    assert "source=C:/ROUTES.CSV target=R:/OUT.PRT" in jobs[3]
    assert "id=84 cancelled" in jobs[4]
    length = int(jobs[4].split("bytes_written=")[1])
    assert len(card["OUT.PRT"]) == length < len(kiosk["ROUTES.CSV"])
    assert kiosk["ROUTES.CSV"].startswith(card["OUT.PRT"])
    offset = port[0].split("offset=")[1]
    date = port[0].split("date=")[1].split()[0]
    observed = [date + "T" + line.split()[0] + offset for line in port[1:]]
    observed.extend(line.split()[0] for line in jobs[1:])
    utc = sorted(
        datetime.fromisoformat(t).astimezone(timezone.utc).strftime("%H:%M:%S")
        for t in observed
    )
    key = (tmp_path / "timeline.txt").read_text().splitlines()[1:]
    assert utc == [line.split()[0] for line in key]
    assert "physical disconnect" in port[-1]
    assert "shared-counter" in port[1] and "session=62" in jobs[0]
    assert all(b"Sam" not in data for data in [*card.values(), *kiosk.values()])
    for name, digest in [
        (
            "card.img",
            "b2f7dc421b9c933e7065d0842ac0d21b219f4a99eb91d97636f333c492a9273e",
        ),
        (
            "kiosk.img",
            "c528a5dadeb9f66b590726943f29a8283eefbce5c57d20e03f920cc02d6d9a21",
        ),
    ]:
        assert hashlib.sha256((images / name).read_bytes()).hexdigest() == digest
