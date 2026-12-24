"""Bounded volume identification for already discovered filesystems."""

import json

from dfworker.gaps import boot_geometry


def identity(block, fs_type):
    geometry = boot_geometry(block)
    if not geometry or geometry[0] != fs_type or not geometry[1]:
        return None
    label = None
    if fs_type == "NTFS":
        raw = block[72:80]
    elif fs_type == "exFAT":
        raw = block[100:104]
    else:
        offset = 67 if fs_type == "FAT32" else 39
        if block[offset - 1] not in (0x28, 0x29):
            return None
        raw = block[offset : offset + 4]
        if block[offset - 1] == 0x29:
            name = block[offset + 4 : offset + 15].strip()
            if name and name.upper() != b"NO NAME" and all(32 <= c < 127 for c in name):
                label = name.decode("ascii")
    serial = raw[::-1].hex().upper()
    # Windows shortcut records use a 32-bit filesystem serial.
    if serial[-8:] in ("00000000", "FFFFFFFF"):
        return None
    return dict(boot_serial=serial, volume_serial=serial[-8:], boot_label=label)


def record_volume(runner, image, part, pid):
    sector = part.start_sector
    if sector < 0 or part.byte_offset != sector * 512 or image.stat().st_size < 512:
        return
    # img_cat treats an end of zero as unbounded. Read two sectors for a raw volume.
    args = ["-s", str(sector), "-e", str(sector)] if sector else ["-e", "1"]
    result = runner.run("img_cat", ["img_cat", *args, str(image)])
    if result.exit_code or len(result.stdout) != (512 if sector else 1024):
        return
    fields = identity(result.stdout[:512], part.fs_type)
    if fields is None:
        return
    fields.update(
        evidence_id=runner.evidence_id,
        partition_id=pid,
        fs_type=part.fs_type,
        start_sector=sector,
        read_audit_id=result.audit_id,
        read_sha256=result.output_sha256,
    )
    runner.record_custom(
        "volume_metadata",
        f"volume_metadata p{pid}",
        fields,
        0,
        json.dumps(fields).encode(),
        0,
    )
