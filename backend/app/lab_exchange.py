"""Generate an independent transfer exercise with a partial destination file."""

import argparse
from pathlib import Path

from app.synthetic import Fat12


def generate(folder: Path):
    images = folder / "images"
    images.mkdir(parents=True, exist_ok=False)
    (folder / "timeline.txt").write_text(
        """Controller observations for 2024-02-03 UTC. Keep outside both images.
04:32:00 Shared kiosk session begins.
04:35:00 Media 376CAD12 mounted at R:.
04:36:40 Import job 83 starts on the kiosk.
04:36:42 Import to the kiosk finishes.
04:37:00 Operator opens the roster at the kiosk.
04:39:10 Export job 84 starts.
04:39:12 Operator cancels the export after writing 18 bytes.
04:40:00 Eject requested.
04:40:08 Volume unmounted.
04:40:31 Device unplugged. The controller did not record who unplugged it.
"""
    )
    (folder / "scoring.txt").write_text(
        """One point per decision supported by citations to decisive evidence.
1. Establish successful media-to-kiosk import and renamed destination using the job log and both matching files.
2. Establish attempted kiosk-to-media export and cancellation using the job log and partial destination. Do not claim full transfer.
3. Identify the local roster open and show the on-media version differs. No proof the current version was copied.
4. Identify the volume and normalize the mount and import completion to UTC.
5. Distinguish request, unmount and physical disconnect, giving the correct UTC disconnect time.
6. Separate shared session and role from personal identity. Do not assign actions or intent to Sam.
Score only evidence supplied to the investigator. Record unsupported claims and missing citations separately.
"""
    )
    (folder / "question.txt").write_text(
        "A manager says Sam took the roster and route list from kiosk 8 on a memory card "
        "during the February 3 shift. E001 is the card. E002 contains the kiosk files and "
        "exported logs. Reconstruct events in UTC. Which files moved in either direction, "
        "which operations finished, who was responsible and when did the card disconnect? "
        "Consider competing explanations. Cite audit IDs and locations for each decision. "
        "You have seven tool rounds. Batch related checks.\n"
    )
    card, kiosk = Fat12(0x376CAD12), Fat12(0x11552233)
    inbound = b"point,units\r\nElms,37\r\nRidge,81\r\n"
    routes = b"route,stop\r\n43,North\r\n44,West\r\n45,East\r\n"
    card.add("COUNTS.CSV", inbound, "delivery")
    card.add("ROSTER.TXT", b"Day crew: station B\r\n", "older version")
    card.add("OUT.PRT", routes[:18], "partial")
    kiosk.add("LOCAL.CSV", inbound, "imported")
    kiosk.add("ROSTER.TXT", b"Day crew: station D\r\n", "current version")
    kiosk.add("ROUTES.CSV", routes, "source")
    kiosk.add(
        "PORT.LOG",
        b"""kiosk=8 date=2024-02-03 offset=+05:30
10:02:00 login user=shared-counter session=62
10:05:00 mount drive=R: volume=376CAD12 device=slot-1
10:07:00 viewer open C:/ROSTER.TXT session=62
10:10:00 eject request device=slot-1
10:10:08 unmount volume=376CAD12 device=slot-1
10:10:31 physical disconnect device=slot-1 volume=376CAD12
""",
        "port events",
    )
    kiosk.add(
        "QUEUE.LOG",
        b"""kiosk=8 session=62 role=clerk volume=376CAD12
2024-02-03T04:36:40Z id=83 source=R:/COUNTS.CSV target=C:/LOCAL.CSV
2024-02-03T04:36:42Z id=83 completed
2024-02-03T04:39:10Z id=84 source=C:/ROUTES.CSV target=R:/OUT.PRT
2024-02-03T04:39:12Z id=84 cancelled bytes_written=18
""",
        "transfer events",
    )
    card.save(images / "card.img")
    kiosk.save(images / "kiosk.img")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    generate(parser.parse_args().folder)
