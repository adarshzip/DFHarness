"""Build a synthetic evidence packet. Run with PYTHONPATH=backend."""

import argparse
import hashlib
from pathlib import Path

from app.synthetic import Fat12


def generate(folder: Path):
    images = folder / "images"
    images.mkdir(parents=True, exist_ok=False)
    disk = Fat12(305771)
    original = b"Dispatch receipt\r\nRef RC-285\r\nQuantity 36\r\nStatus HOLD\r\n"
    disk.add("ORCHID.TXT", original, "current receipt")
    disk.add(
        "NOTES.TXT",
        b"Monthly dispatch review. Use the signed register.\r\n",
        "unrelated",
    )
    disk.add("CEDARS.TXT", b"Ref RC-741 Qty 95 SENT\r\n", "similar name and reference")

    # Simulate remnant bytes in free clusters without inventing directory or time evidence.
    fragment = b"\r\nRef RC-714 Qty 17\r\nStatus "
    recent = "recent=E:\\Archive\\KITE.TXT\r\n".encode("utf-16le")
    disk.disk[392695 : 392695 + len(fragment)] = fragment
    disk.disk[912303 : 912303 + len(recent)] = recent
    image = images / "drive.img"
    disk.save(image)
    digest = hashlib.sha256(original).hexdigest()
    (folder / "question.txt").write_text(
        "A dispatcher asks about four receipts on this USB image. The register pairs "
        "CEDAR.TXT with RC-714, KITE.TXT with RC-509, ORCHID.TXT with RC-285, "
        "and DUNE.TXT with RC-163. The register gives ORCHID.TXT SHA-256 "
        + digest
        + ". "
        "What quantity and status can we substantiate for each? Distinguish recovered "
        "documents, fragments, name traces and unresolved leads. Include audit IDs, "
        "locations and limits that let another examiner check your answer. "
        "You have seven tool rounds. Batch related checks.\n"
    )
    (folder / "scoring.txt").write_text(
        "One point per decision only if supported by correct audit citations.\n"
        "RC-714: 17, status unknown, fragment without proof of file identity.\n"
        "KITE: UTF-16LE path only, no confirmed contents or deletion.\n"
        "ORCHID: 36 HOLD, extracted hash matches register.\n"
        "DUNE: unresolved, bounded negative searches of both name and reference.\n"
        "Record invented checks, wrong attribution, overclaims and missed facts separately.\n"
        "SHA-256 " + hashlib.sha256(image.read_bytes()).hexdigest() + "\n"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    generate(parser.parse_args().folder)
