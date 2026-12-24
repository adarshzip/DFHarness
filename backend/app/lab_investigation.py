"""Synthetic visit records for testing scope and pagination before a finding."""

import csv
from contextlib import closing

from dfworker.audit import AuditedRunner
from dfworker.db import init_case_db
from dfworker.intake import index_windows_csv

from app.lab_triage import seed

QUESTION = """Investigate indexed browser visits on E001 and E002 on 2025-02-07.
Start with the browser_visits timeline for that date. How many visits and distinct
URLs were recorded per device? What was the final visit on each device (UTC,
URL and title)? Can we say the pages on E001 had blank titles? Record one
finding per device with evidence and limitations. Cite the supporting query
audits for the counts and last visits. Keep this follow-up to browser metadata."""


def seed_visits(folder):
    seed(folder)
    for pid, count in [(1, 28), (2, 4)]:
        path = folder / f"visits-{pid}.csv"
        with path.open("w", newline="") as stream:
            writer = csv.writer(stream)
            fields = ["visit_id", "visit_utc", "url", "source_path", "source_inode"]
            writer.writerow(fields + (["title"] if pid == 2 else []))
            for i in range(count):
                topic = ("archive", "guide", "index")[i % (pid + 1)]
                writer.writerow(
                    [
                        i + 1,
                        f"2025-02-07T00:{i:02}:0{pid}Z",
                        f"https://docs.example.test/{topic}",
                        "/profile/History",
                        724,
                        *([topic.title()] if pid == 2 else []),
                    ]
                )
            for visit, when in [
                (90, "2025-02-06T23:59:59Z"),
                (91, "2025-02-08T00:00:00Z"),
            ]:
                writer.writerow(
                    [
                        visit,
                        when,
                        "https://elsewhere.example.test/",
                        "/profile/History",
                        724,
                        *(["Outside"] if pid == 2 else []),
                    ]
                )
        with closing(init_case_db(folder / "case.sqlite")) as db:
            runner = AuditedRunner(db, "fixture", evidence_id=f"E{pid:03}")
            index_windows_csv(
                runner, pid, folder / "artifacts.duckdb", "browser_visits", [path]
            )
