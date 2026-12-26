"""Literal search in the logical disk stream, independent of filesystem indexes."""

import heapq
import itertools
import json
import os
import re
import time
from pathlib import Path

CHUNK = 16 << 20
MAX_LENGTH = 2 << 30
LIMIT = 32
CONTEXT = 24


ENCODINGS = ("utf-8", "utf-16le", "utf-16be")


def matches(data, needle, encoding, pos, boundary):
    while pos < boundary:
        i = data.find(needle, pos)
        if i < 0 or i >= boundary:
            break
        yield i, encoding, needle
        pos = i + 1


def preview(raw, encoding, *, before):
    # A range edge can split a UTF-16 code unit. Align to the match.
    if encoding != "utf-8" and len(raw) % 2:
        raw = raw[1:] if before else raw[:-1]
    return raw.decode(encoding, errors="replace").strip("\x00")


def scan(report, patterns, read):
    """Search candidate starts once. Keep enough tail for cross-chunk context."""
    longest = max(map(len, patterns.values()))
    start, end = report["start"], report["end"]
    cursor = candidate = start
    tail = b""
    hits = report["hits"]
    while cursor < end:
        stop = min(cursor + CHUNK, end)
        block = read(cursor, stop)
        if len(block) != stop - cursor:
            raise OSError(f"Short read at byte {cursor}")
        data = tail + block
        base = cursor - len(tail)
        # Delay candidates lacking right context until the next read.
        boundary = stop if stop == end else max(candidate, stop - longest - CONTEXT + 1)
        streams = (
            matches(data, needle, codec, candidate - base, boundary - base)
            for codec, needle in patterns.items()
        )
        # Never split a group at one offset. Resumption needs only the byte offset.
        for i, group in itertools.groupby(
            heapq.merge(*streams), key=lambda hit: hit[0]
        ):
            same_start = list(group)
            offset = base + i
            if len(hits) + len(same_start) > LIMIT:
                report.update(truncated=True, next_offset=offset, searched_end=offset)
                return
            left = data[max(0, i - CONTEXT) : i]
            for _, codec, needle in same_start:
                right = data[i + len(needle) : i + len(needle) + CONTEXT]
                hits.append(
                    dict(
                        offset=offset,
                        encoding=codec,
                        before_hex=left.hex(),
                        after_hex=right.hex(),
                        before_text=preview(left, codec, before=True),
                        after_text=preview(right, codec, before=False),
                    )
                )
        candidate = boundary
        report["searched_end"] = candidate
        tail = data[max(0, candidate - base - CONTEXT) :]
        cursor = stop
    report["complete"] = True


def source_state(image):
    # The bridge mounts only this source and its segments. Compare metadata,
    # not atime, which a read on some host filesystems can update.
    state = {}
    for path in image.parent.iterdir():
        info = path.stat()
        state[path.name] = (
            info.st_dev,
            info.st_ino,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )
    if image.name not in state:
        raise OSError("Evidence mount unavailable")
    return state


def search(runner, image: Path, request):
    start, length = request["start"], request["length"]
    encoding, term = request["encoding"], request["term"]
    if request["evidence_id"] != runner.evidence_id:
        raise ValueError("Mismatched evidence ID")
    if (
        type(start) is not int
        or not 0 <= start <= 2**53 - 1
        or type(length) is not int
        or not 1 <= length <= MAX_LENGTH
        or encoding not in (*ENCODINGS, "common")
        or not isinstance(term, str)
        or not 1 <= len(term) <= 128
    ):
        raise ValueError("Invalid image search")
    if (
        image.parent != Path("/evidence")
        or not image.is_file()
        or not os.statvfs(image).f_flag & os.ST_RDONLY
    ):
        raise ValueError("Require a read-only evidence mount")
    codecs = ENCODINGS if encoding == "common" else (encoding,)
    patterns = {codec: term.encode(codec) for codec in codecs}
    started = time.monotonic()
    report = dict(
        **request,
        patterns_hex={codec: needle.hex() for codec, needle in patterns.items()},
        hits=[],
        reads=[],
        complete=False,
        truncated=False,
        searched_end=start,
        evidence_limits=[
            "Exact bytes only. Offsets refer to the logical disk. A hit does not "
            "identify a file or prove allocation, deletion or original content. "
            "Only candidate starts below searched_end were checked within this range."
        ],
    )

    if encoding != "common":
        report["needle_hex"] = patterns[encoding].hex()
    else:
        report["evidence_limits"].append(
            "Encoding matches can overlap the same bytes. They are not independent records."
        )

    def read(low, high):
        # img_cat rejects -s 0 and treats -e 0 as unbounded.
        first, last = low // 512, max(1, (high - 1) // 512)
        args = ["-s", str(first)] if first else []
        result = runner.run(
            "img_cat", ["img_cat", "-b", "512", *args, "-e", str(last), str(image)]
        )
        report["reads"].append(result.audit_id)
        expected = min(size, (last + 1) * 512) - first * 512
        if result.exit_code or len(result.stdout) != expected:
            raise OSError(
                f"Incomplete disk read at byte {low} (audit #{result.audit_id})"
            )
        return result.stdout[low % 512 : low % 512 + high - low]

    before = None
    try:
        before = source_state(image)
        stat = runner.run("img_stat", ["img_stat", str(image)])
        report["size_audit_id"] = stat.audit_id
        match = re.search(rb"Size(?: of data)? in bytes:\s*(\d+)", stat.stdout)
        if stat.exit_code or not match:
            raise OSError("Could not determine logical image size")
        size = int(match[1])
        report.update(image_bytes=size, end=min(size, start + length))
        if start >= size:
            raise ValueError("Start offset is outside the logical image")
        if size < 1024 or size % 512:
            raise ValueError(
                "Search requires at least two complete 512-byte sectors and no partial sector"
            )
        if report["end"] - start < min(map(len, patterns.values())):
            raise ValueError(
                "The selected range is shorter than the encoded search term"
            )
        scan(report, patterns, read)
    except (ValueError, OSError) as exc:
        report["error"] = str(exc)
    if before is not None:
        try:
            unchanged = before == source_state(image)
        except OSError:
            unchanged = False
        if not unchanged:
            report.pop("next_offset", None)
            report.update(
                hits=[],
                complete=False,
                truncated=False,
                searched_end=start,
                error="Source changed or became unavailable during search. Verify the original media.",
            )
    payload = json.dumps(report)
    with runner.conn:
        runner.conn.execute(
            "CREATE TABLE IF NOT EXISTS audit_results (audit_id INTEGER PRIMARY KEY, payload TEXT)"
        )
        aid = runner.record_custom(
            "search_disk",
            f"Search {runner.evidence_id} from byte {start} ({encoding})",
            request,
            int("error" in report),
            payload.encode(),
            int((time.monotonic() - started) * 1000),
            save_snapshot=True,
        )
    return dict(report, audit_id=aid)
