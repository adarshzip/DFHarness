"""Check the packet directly, without the fixture writer's allocation metadata."""

import hashlib

import pytest

from app.lab_receipts import generate


def test_receipt_packet(tmp_path):
    generate(tmp_path)
    with pytest.raises(FileExistsError):
        generate(tmp_path)
    raw = (tmp_path / "images/drive.img").read_bytes()
    assert len(raw) == 1474560
    assert (
        hashlib.sha256(raw).hexdigest()
        == "13d55b983f0846bc79dc31220e58e716125f30ffb660f3e4f8b38a4dcd584e71"
    )
    assert len(list((tmp_path / "images").iterdir())) == 1
    entry = raw[9728:9760]
    assert entry[:11] == b"ORCHID  TXT"
    start = (31 + int.from_bytes(entry[26:28], "little")) * 512
    body = raw[start : start + int.from_bytes(entry[28:32], "little")]
    assert hashlib.sha256(body).hexdigest() in (tmp_path / "question.txt").read_text()
    assert b"RC-285\r\nQuantity 36\r\nStatus HOLD" in body
    for needle, offset in [
        (b"RC-714 Qty 17", 392701),
        ("KITE.TXT".encode("utf-16le"), 912339),
    ]:
        assert raw.find(needle) == raw.rfind(needle) == offset
        cluster = offset // 512 - 31
        for copy in [1, 10]:
            pos = copy * 512 + 3 * cluster // 2
            pair = int.from_bytes(raw[pos : pos + 2], "little")
            assert (pair >> (4 * (cluster % 2))) & 4095 == 0
    for encoding in ("utf-8", "utf-16le", "utf-16be"):
        for term in ("DUNE.TXT", "RC-163", "RC-509", "CEDAR.TXT"):
            assert term.encode(encoding) not in raw
