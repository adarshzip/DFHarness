"""Exercise recovery after interruption or a full output volume on generated FAT images."""

import os
import subprocess
import uuid

from app.case_store import CaseStore
from app.config import WORKER_IMAGE
from app.intake_jobs import IntakeJobManager
from app.review import check_citation, saved_comparison
from app.synthetic import generate

# Only the disposable second worker is modified. Exit after the real filesystem
# listing and its audit commit, before application parsing or final status updates.
INTERRUPT = """
import os
from pathlib import Path
from dfworker import intake
intake.index_applications = lambda *a, **kw: os._exit(73)
intake.run_intake(Path('/evidence/stick.img'), Path('/case'), 'Recovery',
                  host_path=os.environ['LAB_IMAGE'], add=True)
"""


def evaluate_recovery(root, *, storage=False):
    truth = generate(root)
    images = root / "images"
    case = "Recovery"
    folder = root / "cases" / case
    os.environ["DFHARNESS_CASES_DIR"] = str(folder.parent)
    manager = IntakeJobManager()
    manager.start_job(str(images / "office.img"), case, sync=True)
    store = CaseStore()
    query = store.query_artifacts(
        case, "SELECT evidence_id,name FROM filesystem_entries WHERE name='/PLAN.CSV'"
    )
    aid = query["audit_id"]
    fid = store.create_finding(
        case,
        "First listing",
        "PLAN.CSV appears on E001",
        "Indexed name only",
        {},
        [aid],
    )["id"]
    rid = check_citation(store, case, aid)["replay_id"]
    store.update_finding_status(case, fid, "verified", "Checked indexed name", [rid])
    before = saved_comparison(store, case, fid, rid)
    job = str(uuid.uuid4())
    image = images / "stick.img"
    limits = []
    args = ["python3", "-c", INTERRUPT]
    if storage:
        # One page for the listing. Writing the derived CSV then hits ENOSPC.
        limits = ["--tmpfs", "/case/parsed:rw,size=4096"]
        args = [
            "python3",
            "-m",
            "dfworker.cli",
            "intake",
            "--add",
            "--image",
            "/evidence/stick.img",
            "--host-path",
            str(image),
            "--case-dir",
            "/case",
            "--case-name",
            case,
        ]
    worker = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--name",
            f"dfharness-intake-{job}",
            "-e",
            f"DFHARNESS_INTAKE_JOB={job}",
            "-e",
            f"LAB_IMAGE={image}",
            "-v",
            f"{images}:/evidence:ro",
            "-v",
            f"{folder}:/case",
            *limits,
            WORKER_IMAGE,
            *args,
        ],
        capture_output=True,
        text=True,
    )
    if storage and (
        worker.returncode != 1 or "No space left on device" not in worker.stderr
    ):
        raise RuntimeError(f"Expected a full output volume. {worker.stderr[-1000:]}")
    if not storage and worker.returncode != 73:
        raise RuntimeError("Worker did not reach the planned interruption")
    restarted = IntakeJobManager()
    restarted.reconnect(case)
    reopened = CaseStore()
    summary = reopened.get_case_summary(case)
    finding = reopened.list_findings(case)[0]
    rows = reopened.query_artifacts(
        case,
        "SELECT evidence_id,name FROM filesystem_entries WHERE name IN ('/PLAN.CSV','/BUDGET.CSV') ORDER BY evidence_id",
    )["rows"]
    expected = [["E001", "/PLAN.CSV"]]
    if not storage:
        expected.append(["E002", "/BUDGET.CSV"])
    checks = dict(
        interrupted=restarted.get_job(job)["status"] == "failed",
        source_states=[e["status"] for e in summary["evidence"]]
        == ["ready", "partial"],
        case_partial=summary["case"]["status"] == "partial",
        image_hashes=all(
            e["image_sha256"] == truth["sources"][e["evidence_id"]]["sha256"]
            for e in summary["evidence"]
        ),
        listings=query["rows"] == [["E001", "/PLAN.CSV"]] and rows == expected,
        decision=finding["status"] == "verified"
        and finding["reviews"][0]["note"] == "Checked indexed name",
        snapshots=saved_comparison(reopened, case, fid, rid) == before,
        stable=restarted.reconnect(case) is None
        and reopened.get_case_summary(case)["evidence"] == summary["evidence"],
    )
    if storage:
        checks["storage_diagnostic"] = (
            "insufficient storage" in restarted.get_job(job)["error"]
        )
        checks["no_partial_rows"] = reopened.query_artifacts(
            case, "SELECT count(*) FROM filesystem_entries WHERE evidence_id='E002'"
        )["rows"] == [[0]]
    return dict(checks=checks, passed=all(checks.values()), paid_requests=0)
