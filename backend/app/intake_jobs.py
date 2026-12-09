"""Background intake job runner streaming worker stderr progress lines."""

from __future__ import annotations

import json
import subprocess
import threading
import uuid
from pathlib import Path
from typing import Any

from app.config import (
    WORKER_IMAGE,
    get_case_dir,
    sanitize_image_path,
    suggest_case_name,
    validate_case_name,
)


class IntakeJobManager:
    """Tracks asynchronous dockerized intake jobs in memory."""

    def __init__(self, worker_image: str = WORKER_IMAGE) -> None:
        self.worker_image = worker_image
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

    def start_job(self, image_path_raw: str, case_name_raw: str | None = None) -> dict[str, Any]:
        resolved_image = sanitize_image_path(image_path_raw)
        if not resolved_image.is_file():
            raise FileNotFoundError(f"Disk image not found: {resolved_image}")

        case_name = validate_case_name(
            case_name_raw.strip() if case_name_raw and case_name_raw.strip() else suggest_case_name(resolved_image)
        )
        case_dir = get_case_dir(case_name)
        case_dir.mkdir(parents=True, exist_ok=True)
        (case_dir / "case_meta.json").write_text(
            json.dumps(
                {"host_image_path": str(resolved_image), "case_name": case_name},
                indent=2,
            ),
            encoding="utf-8",
        )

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

        thread = threading.Thread(
            target=self._run_worker,
            args=(job_id, resolved_image, case_dir, case_name),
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
    ) -> None:
        cmd = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{resolved_image.parent}:/evidence:ro",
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
        ]
        self._append_log(job_id, f"[host] Starting worker intake for {resolved_image.name}...")
        try:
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
                detail = "\n".join(stderr_lines[-10:]) or stdout_data.strip() or f"exit code {proc.returncode}"
                with self._lock:
                    self._jobs[job_id]["status"] = "failed"
                    self._jobs[job_id]["error"] = detail
                return

            parsed = json.loads(stdout_data)
            with self._lock:
                self._jobs[job_id]["status"] = "completed"
                self._jobs[job_id]["result"] = parsed
        except Exception as exc:
            with self._lock:
                self._jobs[job_id]["status"] = "failed"
                self._jobs[job_id]["error"] = str(exc)

    def get_job(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise FileNotFoundError(f"Intake job not found: {job_id}")
            return {
                "job_id": job["job_id"],
                "case_name": job["case_name"],
                "image_path": job["image_path"],
                "status": job["status"],
                "logs": list(job["logs"]),
                "result": job["result"],
                "error": job["error"],
            }
