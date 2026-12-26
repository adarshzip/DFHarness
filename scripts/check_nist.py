"""Compare one extracted file with the NIST CFTT deleted-file layouts."""

import argparse
import hashlib
from pathlib import Path


# July 2012 layout, pp. 92–94, 185–188 and 244–245.
# Each extent is an absolute 512-byte sector and a byte count including any tail.
TARGETS = {
    "dfr-01-fat.dd": {
        "XBEID.TXT": [(298, 712)],
        "Betelgeuse.txt": [(17058, 712)],
        "Bellatrix.txt": [(90243, 712)],
    },
    "dfr-01-ntfs.dd": {"Bunda.txt": [(107005, 4296)]},
    "dfr-02-ntfs.dd": {"Bunda.txt": [(109253, 4096), (109269, 4096)]},
    "dfr-01-xfat.dd": {"Betelgeuse.txt": [(2392, 4396)]},
}


def reference(image: Path, name: str) -> bytes:
    chunks = []
    with image.open("rb") as source:
        for sector, count in TARGETS[image.name][name]:
            source.seek(sector * 512)
            chunk = source.read(count)
            if len(chunk) != count:
                raise ValueError(f"Short read at sector {sector}")
            chunks.append(chunk)
    data = b"".join(chunks)
    if b"File " + name.encode() + b" " not in data[:64]:
        raise ValueError("Unexpected NIST file header. Check image and edition.")
    return data


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="Uncompressed .dd with original name")
    parser.add_argument("name", help="Original filename from the published layout")
    parser.add_argument("extracted", type=Path, help="File exported by the examiner")
    args = parser.parse_args()
    if args.name not in TARGETS.get(args.image.name, {}):
        parser.error("Unsupported image or filename. See docs/validation.md.")
    try:
        expected = reference(args.image, args.name)
        with args.extracted.open("rb") as export:
            actual = export.read(len(expected) + 1)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if actual != expected:
        parser.exit(1, "Extracted bytes differ from the published extents.\n")
    print(f"Match · {len(expected)} bytes · SHA-256 {hashlib.sha256(expected).hexdigest()}")


if __name__ == "__main__":
    main()
