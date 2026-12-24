"""Local device-count benchmark with a fixed, synthetic workload."""

import os
import statistics
import time

from app.case_store import CaseStore
from app.intake_jobs import IntakeJobManager
from app.synthetic import Fat12

QUERY = """SELECT evidence_id, COUNT(*), COUNT(DISTINCT name)
           FROM filesystem_entries WHERE name LIKE '/F%.TXT'
           GROUP BY evidence_id ORDER BY evidence_id"""


def measure(action, validate):
    samples = []
    for _ in range(5):
        start = time.perf_counter()
        result = action()
        samples.append(1000 * (time.perf_counter() - start))
        if not validate(result):
            raise RuntimeError("Incorrect benchmark result")
    return round(statistics.median(samples), 2)


def benchmark(root):
    images = root / "images"
    images.mkdir(parents=True, exist_ok=False)
    folder = root / "cases" / "Scale"
    os.environ["DFHARNESS_CASES_DIR"] = str(folder.parent)
    manager = IntakeJobManager()
    store = CaseStore()
    points = []
    elapsed = 0
    expected = []
    for i in range(1, 9):
        eid = f"E{i:03d}"
        image = images / f"{eid}.img"
        disk = Fat12(3000 + i)
        for n in range(200):
            disk.add(f"F{i:02d}{n:04d}.TXT", f"{eid} record {n}".encode(), "scale")
        truth = disk.save(image)
        start = time.perf_counter()
        result = manager.start_job(str(image), "Scale", add=i > 1, sync=True)
        elapsed += time.perf_counter() - start
        if (result["status"], result["evidence_id"], result["image_sha256"]) != (
            "ready",
            eid,
            truth["sha256"],
        ):
            raise RuntimeError(f"Unexpected intake result for {eid}")
        expected.append([eid, 200, 200])
        if i not in (1, 2, 4, 8):
            continue
        summary_ms = measure(
            lambda: store.get_case_summary("Scale"),
            lambda data: (
                [s["media_status"] for s in data["evidence"]] == ["available"] * i
            ),
        )
        query_ms = measure(
            lambda: store.query_artifacts("Scale", QUERY),
            lambda data: data["rows"] == expected,
        )
        points.append(
            dict(
                devices=i,
                fixture_files=200 * i,
                input_bytes=i * image.stat().st_size,
                case_bytes=sum(
                    p.stat().st_size for p in folder.rglob("*") if p.is_file()
                ),
                cumulative_intake_seconds=round(elapsed, 3),
                median_summary_ms=summary_ms,
                median_audited_query_ms=query_ms,
            )
        )
    return dict(
        workload="FAT12, sequential Docker intake, five local reads per checkpoint",
        points=points,
        paid_requests=0,
        passed=True,
    )
