"""Bounded discovery of unlisted filesystems in mmls unallocated ranges."""

import json
import re
import time
from pathlib import Path

from dfworker.audit import AuditedRunner

SECTOR = 512
EDGE = 2049  # One MiB plus the next aligned sector.
MAX_GAPS = 16
MAX_PROBES = 32
CHUNK = 32768  # 16 MiB
MAX_WINDOWS = 4096  # 64 GiB at most per deep scan


def check_layout(runner, image, parts, ranges, sector_size, issues):
    stat = runner.run("img_stat", ["img_stat", str(image)])
    size = re.search(rb"Size(?: of data)? in bytes:\s*(\d+)", stat.stdout)
    limit = (
        int(size[1]) // sector_size
        if size and sector_size > 0 and not stat.exit_code
        else None
    )
    if limit is None:
        issues.append("Image size unavailable. Partition bounds could not be verified.")
    spans = [
        (p.start_sector, p.start_sector + p.length_sectors, f"Slot {p.slot}")
        for p in parts
    ]
    spans.extend((a, b, f"Gap at sector {a}") for a, b in ranges)
    previous = None
    for start, end, name in sorted(spans):
        if limit is not None and end > limit:
            issues.append(
                f"{name} ends at sector {end - 1}, beyond the image ({limit} sectors)."
            )
        if previous and start < previous[1]:
            issues.append(f"{name} overlaps {previous[2]} at sector {start}.")
        if not previous or end > previous[1]:
            previous = (start, end, name)
    return stat.audit_id, limit


def boot_geometry(block: bytes) -> tuple[str, int] | None:
    """Read a candidate boot sector. A signature alone never registers a volume."""
    if len(block) != SECTOR or block[510:] != b"\x55\xaa":
        return None

    def number(pos, size):
        return int.from_bytes(block[pos : pos + size], "little")

    if block[3:11] == b"EXFAT   ":
        if block[108] != 9:
            return None
        return "exFAT", number(72, 8)
    if number(11, 2) != SECTOR:
        return None
    if block[3:11] == b"NTFS    ":
        return "NTFS", number(40, 8)
    if block[13] not in (1, 2, 4, 8, 16, 32, 64, 128):
        return None
    if not number(14, 2) or block[16] not in (1, 2):
        return None
    if block[82:90] == b"FAT32   ":
        return "FAT32", number(32, 4)
    if block[54:62] in (b"FAT12   ", b"FAT16   "):
        return block[54:59].decode("ascii"), number(19, 2) or number(32, 4)
    return None


def _windows(start, end, deep):
    """Half-open ranges. Avoid reading small gaps twice."""
    if deep:
        for low in range(start, end, CHUNK):
            yield low, min(low + CHUNK, end)
        return
    stop = min(end, start + EDGE)
    yield start, stop
    if end > stop:
        yield max(stop, end - EDGE), end


def scan(
    runner: AuditedRunner,
    image: Path,
    ranges,
    listed,
    sector_size,
    table_id,
    *,
    deep=False,
    issues=None,
    progress=None,
):
    started = time.monotonic()
    occupied = [(p.start_sector, p.start_sector + p.length_sectors) for p in listed]
    windows, confirmed, rejected = [], [], []
    issues = list(issues or [])
    stat_id, limit = check_layout(runner, image, listed, ranges, sector_size, issues)
    report = dict(
        mode="deep" if deep else "quick",
        anomalies=issues,
        image_size_audit_id=stat_id,
        image_sectors=limit,
        read_limit_reached=False,
        sectors_read=0,
        gap_sectors=sum(end - max(start, 1) for start, end in ranges),
        partition_table_audit_id=table_id,
        sector_size=sector_size,
        gap_count=len(ranges),
        gap_ranges=[{"start_sector": start, "length_sectors": end-start} for start,end in ranges],
        edge_sectors=EDGE,
        windows=windows,
        confirmed=confirmed,
        rejected=rejected,
        skipped_gaps=0,
        probe_limit_reached=False,
    )
    for index, (start, end) in enumerate(ranges):
        if (
            sector_size != SECTOR
            or (not deep and index >= MAX_GAPS)
            or end <= start
            or (limit is not None and end > limit)
            or report["probe_limit_reached"]
        ):
            report["skipped_gaps"] += 1
            continue
        # Sector zero contains the partition table. img_cat rejects explicit -s 0.
        if end <= 1:
            continue
        for low, high in _windows(max(1, start), end, deep):
            if len(windows) >= MAX_WINDOWS:
                report["read_limit_reached"] = True
                report["skipped_gaps"] += 1
                break
            if deep and progress and len(windows) % 16 == 0:
                progress(
                    f"Deep scan · gap {index + 1} of {len(ranges)} · sector {low:,} of {end - 1:,}"
                )
            read = runner.run(
                "img_cat", ["img_cat", "-s", str(low), "-e", str(high - 1), str(image)]
            )
            complete = read.exit_code == 0 and len(read.stdout) == (high - low) * SECTOR
            windows.append(
                dict(
                    start_sector=low,
                    end_sector=high - 1,
                    audit_id=read.audit_id,
                    complete=complete,
                )
            )
            if not complete:
                continue
            report["sectors_read"] += high - low
            for offset in range(low, high):
                pos = (offset - low) * SECTOR
                if read.stdout[pos + 510] != 0x55:
                    continue
                if any(a <= offset < b for a, b in occupied):
                    continue
                candidate = boot_geometry(read.stdout[pos : pos + SECTOR])
                if not candidate:
                    continue
                if len(confirmed) + len(rejected) >= MAX_PROBES:
                    report["probe_limit_reached"] = True
                    break
                fs, length = candidate
                stop = offset + length
                item = dict(
                    start_sector=offset,
                    length_sectors=length,
                    fs_type=fs,
                    boot_audit_id=read.audit_id,
                )
                if (
                    length < 1
                    or stop > end
                    or any(a < stop and offset < b for a, b in occupied)
                ):
                    rejected.append(dict(**item, reason="Invalid extent or overlap"))
                    continue
                probe = runner.run(
                    "fsstat", ["fsstat", "-t", "-o", str(offset), str(image)]
                )
                item["fs_audit_id"] = probe.audit_id
                if (
                    probe.exit_code
                    or probe.stdout.strip().lower() != fs.lower().encode()
                ):
                    rejected.append(
                        dict(**item, reason="Filesystem type not confirmed")
                    )
                    continue
                root = runner.run("fls", ["fls", "-o", str(offset), str(image)])
                item["root_audit_id"] = root.audit_id
                if root.exit_code:
                    rejected.append(dict(**item, reason="Root directory unreadable"))
                    continue
                confirmed.append(item)
                occupied.append((offset, stop))
            if report["probe_limit_reached"]:
                break
    payload = json.dumps(report)
    aid = runner.record_custom(
        "volume_scan",
        "Deep scan of partition gaps"
        if deep
        else "Check unallocated partition boundaries for unlisted filesystems",
        report,
        0,
        payload.encode(),
        int((time.monotonic() - started) * 1000),
    )
    runner.conn.execute(
        "CREATE TABLE IF NOT EXISTS audit_results (audit_id INTEGER PRIMARY KEY, payload TEXT)"
    )
    runner.conn.execute("INSERT INTO audit_results VALUES (?,?)", (aid, payload))
    runner.conn.commit()
    return aid, confirmed
