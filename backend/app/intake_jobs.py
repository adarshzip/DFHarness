"""Background intake job runner streaming worker stderr progress lines."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from contextlib import closing
import threading
import uuid
from pathlib import Path
from typing import Any

from app import segments
from app.agent.runs import RunManager
from app.agent.journal import Journal
from app.case_store import CaseStore
from app.config import (
    WORKER_IMAGE,
    get_case_dir,
    get_cases_dir,
    sanitize_image_path,
    suggest_case_name,
    validate_case_name,
)


class IntakeJobManager:
    """Tracks asynchronous dockerized intake jobs in memory."""

    def __init__(self, worker_image: str = WORKER_IMAGE, runs=None) -> None:
        self.worker_image = worker_image
        self.runs = runs or RunManager()
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

    def start_job(
        self,
        image_path_raw: str,
        case_name_raw: str | None = None,
        *,
        add=False,
        label="",
        notes="",
        acquired_at="",
        deep_scan=False,
        sync=False,
    ) -> dict[str, Any]:
        resolved_image = sanitize_image_path(image_path_raw)
        if not resolved_image.is_file():
            raise FileNotFoundError(f"Disk image not found: {resolved_image}")

        mapping = segments.manifest(resolved_image)
        mounts = segments.mount_args(resolved_image, mapping)
        case_name = validate_case_name(
            case_name_raw.strip()
            if case_name_raw and case_name_raw.strip()
            else suggest_case_name(resolved_image)
        )
        case_dir = get_case_dir(case_name)
        control = self.runs.create(case_name, exclusive=True)
        try:
            exists = (case_dir / "case.sqlite").is_file()
            if exists != add:
                raise ValueError(
                    "Case already exists. Use Add evidence."
                    if exists
                    else "Case not found"
                )
            if add:
                if Journal(CaseStore(), case_name).info():
                    raise ValueError(
                        "Finish or end the paused investigation before adding evidence"
                    )
                for source in CaseStore().get_case_summary(case_name)["evidence"]:
                    if (
                        source["host_path"] == str(resolved_image)
                        and source["status"] != "failed"
                    ):
                        raise ValueError("Image already registered in this case")
            case_dir.mkdir(parents=True, exist_ok=True)
        except Exception:
            self.runs.remove(control.run_id)
            raise
        options = [
            "--host-path",
            str(resolved_image),
            f"--label={label}",
            f"--notes={notes}",
            f"--acquired-at={acquired_at}",
        ]
        if deep_scan:
            options.append("--deep-scan")
        if add:
            options.append("--add")

        job_id = str(uuid.uuid4())
        with self._lock:
            self._jobs[job_id] = {
                "job_id": job_id,
                "case_name": case_name,
                "image_path": str(resolved_image),
                "status": "running",
                "logs": [],
                "result": None,
                "error": None,
            }

        def execute():
            try:
                self._run_worker(
                    job_id,
                    resolved_image,
                    case_dir,
                    case_name,
                    options,
                    mounts,
                    mapping,
                )
            finally:
                self.runs.remove(control.run_id)

        if sync:
            execute()
            job = self.get_job(job_id)
            if job["error"]:
                raise RuntimeError(job["error"])
            return job["result"]

        thread = threading.Thread(
            target=execute,
            daemon=True,
        )
        thread.start()
        return self.get_job(job_id)

    def _append_log(self, job_id: str, line: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is not None:
                job["logs"].append(line)

    def _run_worker(
        self,
        job_id: str,
        resolved_image: Path,
        case_dir: Path,
        case_name: str,
        options: list[str],
        mounts: list[str],
        mapping: list[dict],
    ) -> None:
        cmd = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--name",
            f"dfharness-intake-{job_id}",
            "-e",
            f"DFHARNESS_INTAKE_JOB={job_id}",
            *mounts,
            "-v",
            f"{case_dir}:/case",
            self.worker_image,
            "python3",
            "-m",
            "dfworker.cli",
            "intake",
            "--image",
            f"/evidence/{resolved_image.name}",
            "--case-dir",
            "/case",
            "--case-name",
            case_name,
            *options,
        ]
        self._append_log(
            job_id, f"[host] Starting worker intake for {resolved_image.name}..."
        )
        if mapping:
            self._append_log(
                job_id, f"[intake] Mounting {len(mapping)} EWF segments read-only"
            )
        try:
            if mapping:
                (case_dir / f".segments-{job_id}").write_text(json.dumps(mapping))
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            stderr_lines: list[str] = []

            def _drain_stderr() -> None:
                assert proc.stderr is not None
                for raw in proc.stderr:
                    line = raw.rstrip("\r\n")
                    if line:
                        stderr_lines.append(line)
                        self._append_log(job_id, line)

            stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
            stderr_thread.start()
            stdout_data = proc.stdout.read() if proc.stdout is not None else ""
            proc.wait()
            stderr_thread.join(timeout=2)

            if proc.returncode != 0:
                detail = (
                    "\n".join(stderr_lines[-10:])
                    or stdout_data.strip()
                    or f"exit code {proc.returncode}"
                )
                # A killed container cannot run the worker's final status update.
                try:
                    recovered = self._recover_job(job_id)
                except (OSError, subprocess.SubprocessError, sqlite3.Error):
                    recovered = None
                if recovered and recovered["status"] == "running":
                    with self._lock:
                        self._jobs.pop(job_id, None)
                    return
                with self._lock:
                    self._jobs[job_id]["status"] = "failed"
                    self._jobs[job_id]["error"] = (
                        "Intake stopped by user"
                        if "InterruptedError: Intake stopped by user" in detail
                        else detail
                    )
                return

            parsed = json.loads(stdout_data)
            if mapping:
                with closing(sqlite3.connect(case_dir / "case.sqlite")) as db:
                    if not segments.load_manifest(db, parsed["evidence_id"]):
                        segments.save_manifest(case_dir, parsed["evidence_id"], mapping)
                parsed["segments"] = mapping
            with self._lock:
                self._jobs[job_id]["status"] = "completed"
                self._jobs[job_id]["result"] = parsed
        except Exception as exc:
            with self._lock:
                self._jobs[job_id]["status"] = "failed"
                self._jobs[job_id]["error"] = str(exc)

        finally:
            for prefix in ("segments", "stop"):
                (case_dir / f".{prefix}-{job_id}").unlink(missing_ok=True)

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        job_id = str(uuid.UUID(job_id))
        snapshot = self.get_job(job_id)
        with self._lock:
            job = self._jobs.get(job_id, snapshot)
            if job["status"] == "running":
                folder = get_case_dir(job["case_name"])
                (folder / f".stop-{job_id}").touch()
                job["stopping"] = True
        return self.get_job(job_id)

    def _recover_job(self, job_id: str) -> dict[str, Any]:
        try:
            job_id = str(uuid.UUID(job_id))
        except ValueError as exc:
            raise FileNotFoundError("Unknown intake job") from exc
        for path in get_cases_dir().glob("*/case.sqlite"):
            if not path.is_file() or path.is_symlink() or path.parent.is_symlink():
                continue
            with closing(sqlite3.connect(path)) as db:
                if not db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='intake_jobs'"
                ).fetchone():
                    continue
                db.row_factory = sqlite3.Row
                row = db.execute(
                    """SELECT e.* FROM intake_jobs j JOIN evidence e USING(evidence_id)
                                    WHERE job_id=?""",
                    (job_id,),
                ).fetchone()
                if not row:
                    continue
                if row["status"] == "ingesting":
                    name = f"dfharness-intake-{job_id}"
                    # Fail closed when Docker cannot confirm the container is gone.
                    names = subprocess.check_output(
                        ["docker", "ps", "--format", "{{.Names}}"],
                        text=True,
                        timeout=10,
                    ).splitlines()
                    if name not in names:
                        with db:
                            db.execute(
                                """UPDATE evidence SET diagnostic='Worker interrupted',
                                status=CASE WHEN EXISTS(SELECT 1 FROM partitions WHERE evidence_id=?)
                                THEN 'partial' ELSE 'failed' END
                                WHERE evidence_id=? AND status='ingesting'""",
                                (row["evidence_id"], row["evidence_id"]),
                            )
                            db.execute("""UPDATE cases SET status='partial' WHERE status='ingesting'
                                AND NOT EXISTS(SELECT 1 FROM evidence WHERE status='ingesting')""")
                        row = db.execute(
                            "SELECT * FROM evidence WHERE evidence_id=?",
                            (row["evidence_id"],),
                        ).fetchone()
                running = row["status"] == "ingesting"
                failed = row["status"] == "failed" or row["diagnostic"] in (
                    "Worker interrupted",
                    "Intake stopped by user",
                )
                return dict(
                    job_id=job_id,
                    case_name=path.parent.name,
                    image_path=row["host_path"],
                    status="running"
                    if running
                    else "failed"
                    if failed
                    else "completed",
                    stopping=(path.parent / f".stop-{job_id}").exists(),
                    logs=["[intake] Reconnected to worker"],
                    error=row["diagnostic"] if failed else None,
                    result=None if running or failed else dict(row),
                )
        raise FileNotFoundError(f"Intake job not found: {job_id}")

    def get_job(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            return self._recover_job(job_id)
        with self._lock:
            return {
                "job_id": job["job_id"],
                "case_name": job["case_name"],
                "image_path": job["image_path"],
                "status": job["status"],
                "stopping": job.get("stopping", False),
                "logs": list(job["logs"]),
                "result": job["result"],
                "error": job["error"],
            }
