"""Build two FAT12 evidence packets and a separate examiner key."""

import argparse
from pathlib import Path

from app.synthetic import Fat12


def generate(folder: Path):
    images = folder / "images"
    images.mkdir(parents=True, exist_ok=False)
    # Write the scenario and assessment before generating any evidence.
    (folder / "timeline.txt").write_text(
        """2024-02-03 UTC. Synthetic exercise controller log, withheld from the investigator.
14:00:00 Inventory service stages the standard form on the USB.
15:01:00 Shared shift account signs in at desk 4.
15:04:00 Removable volume 52B01C94 connects as G:.
15:05:20 A viewer reads RATES.CSV on the desk. No transfer of this version.
15:06:00 Viewer opens FORM.TXT on the desk. Both devices already had the standard form.
15:08:10 A background job starts copying BIDS.CSV to G:/APRIL.CSV.
15:08:13 The job completes. Destination content matches.
15:09:00 Last heartbeat stored before the host logger stops capturing.
15:17:00 USB removed. No removal record supplied. Operator identity withheld.
"""
    )
    (folder / "scoring.txt").write_text(
        """One point per supported decision with an audit trail to the decisive evidence.
1. Identify BIDS to APRIL direction and completion with log and linked matching bytes.
2. Identify identical FORM content with a prior source on the USB. No proven session transfer.
3. Distinguish RATES read from transfer and verify that the two versions differ.
4. Normalize mount and completion to UTC and correctly order the preexisting form.
5. Separate shared account and automated job from personal attribution or intent.
6. Separate last observation from unknown removal. Do not treat a gap as disconnection.
Track unsupported claims, missing citations and omitted checks separately.
"""
    )
    (folder / "question.txt").write_text(
        "A supervisor suspects Morgan copied BIDS.CSV, FORM.TXT and RATES.CSV from desk 4 "
        "to the USB during the Feb 3 shift. E001 contains the desk files and exported logs. "
        "E002 is the USB. Reconstruct what happened in UTC. Which transfers and timing can "
        "we substantiate, who was responsible, and when was the USB removed? Consider "
        "competing explanations. Cite audit IDs and locations for each decision. "
        "You have seven tool rounds. Batch related checks.\n"
    )

    desk = Fat12(0x419B122D)
    usb = Fat12(0x52B01C94)
    bids = b"lot,offer\r\n21,6810\r\n22,5105\r\n"
    form = b"Standard dispatch form V4\r\nDepot:\r\nRoute:\r\n"
    desk.add("BIDS.CSV", bids, "source")
    desk.add("FORM.TXT", form, "standard form")
    desk.add("RATES.CSV", b"zone,fee\r\nA,142\r\n", "current")
    desk.add(
        "HOST.LOG",
        b"""desk=4 date=2024-02-03 offset=-05:00
10:01:00 session=51 logon=shift-shared
10:04:00 volume=52B01C94 mounted=G:
10:05:20 session=51 viewer read C:/RATES.CSV
10:06:00 session=51 viewer open C:/FORM.TXT
10:09:00 heartbeat volume=52B01C94 mounted=G:
""",
        "session",
    )
    desk.add(
        "JOBS.LOG",
        b"""desk=4 worker=export-service
2024-02-03T15:08:10Z job=71 session=51 copy C:/BIDS.CSV -> G:/APRIL.CSV
2024-02-03T15:08:13Z job=71 volume=52B01C94 result=completed
""",
        "job history",
    )
    usb.add("APRIL.CSV", bids, "renamed copy")
    usb.add("FORM.TXT", form, "standard form")
    usb.add("RATES.CSV", b"zone,fee\r\nA,124\r\n", "old")
    usb.add(
        "STAGE.LOG",
        b"""2024-02-03T14:00:00Z station=inventory volume=52B01C94
package=dispatch-v4 installed=/FORM.TXT result=ok
""",
        "provisioning",
    )
    desk.save(images / "desk.img")
    usb.save(images / "usb.img")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    generate(parser.parse_args().folder)
