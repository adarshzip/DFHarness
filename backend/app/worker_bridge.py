"""Subprocess bridge invoking the network-isolated forensic worker container."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from app.config import WORKER_IMAGE, get_case_dir, validate_case_name


class WorkerError(RuntimeError):
    """Raised when a worker container command fails."""


class WorkerBridge:
    """Executes dfworker CLI commands inside a read-only, network-isolated container."""

    def __init__(self, worker_image: str = WORKER_IMAGE) -> None:
        self.worker_image = worker_image

    def _run_docker(
        self,
        case_dir: Path,
        cli_args: list[str],
        evidence_dir: Path | None = None,
    ) -> dict:
        cmd = ["docker", "run", "--rm", "--network", "none"]
        if evidence_dir is not None:
            cmd.extend(["-v", f"{evidence_dir}:/evidence:ro"])
        cmd.extend(["-v", f"{case_dir}:/case", self.worker_image, "python3", "-m", "dfworker.cli"])
        cmd.extend(cli_args)

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            detail = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
            raise WorkerError(f"Worker command failed: {detail}")
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise WorkerError(f"Invalid JSON from worker: {proc.stdout[:500]}") from exc

    def _load_evidence_dir(self, case_dir: Path) -> Path:
        meta_path = case_dir / "case_meta.json"
        if not meta_path.is_file():
            raise FileNotFoundError(
                f"case_meta.json not found in {case_dir}; cannot locate host disk image"
            )
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        host_image = Path(meta["host_image_path"]).resolve()
        if not host_image.is_file():
            raise FileNotFoundError(f"Host disk image not found: {host_image}")
        return host_image.parent

    def run_intake(self, image_path: Path, case_name: str) -> dict:
        """Initialize a case directory, record host image path, and run baseline intake."""
        safe_name = validate_case_name(case_name)
        abs_image = image_path.resolve()
        if not abs_image.is_file():
            raise FileNotFoundError(f"Disk image not found: {abs_image}")

        case_dir = get_case_dir(safe_name)
        case_dir.mkdir(parents=True, exist_ok=True)
        meta_path = case_dir / "case_meta.json"
        meta_path.write_text(
            json.dumps(
                {"host_image_path": str(abs_image), "case_name": safe_name},
                indent=2,
            ),
            encoding="utf-8",
        )

        return self._run_docker(
            case_dir=case_dir,
            evidence_dir=abs_image.parent,
            cli_args=[
                "intake",
                "--image",
                f"/evidence/{abs_image.name}",
                "--case-dir",
                "/case",
                "--case-name",
                safe_name,
            ],
        )

    def run_list_dir(
        self,
        case_name: str,
        partition_id: int,
        inode: str | None = None,
        initiator: str = "human",
    ) -> dict:
        """List directory entries via TSK fls inside the worker container."""
        case_dir = get_case_dir(case_name)
        evidence_dir = self._load_evidence_dir(case_dir)
        args = [
            "list-dir",
            "--case-dir",
            "/case",
            "--partition-id",
            str(partition_id),
            "--initiator",
            initiator,
        ]
        if inode:
            args.extend(["--inode", inode])
        return self._run_docker(case_dir=case_dir, evidence_dir=evidence_dir, cli_args=args)

    def run_istat(
        self,
        case_name: str,
        partition_id: int,
        inode: str,
        initiator: str = "human",
    ) -> dict:
        """Inspect inode metadata via TSK istat inside the worker container."""
        case_dir = get_case_dir(case_name)
        evidence_dir = self._load_evidence_dir(case_dir)
        args = [
            "istat",
            "--case-dir",
            "/case",
            "--partition-id",
            str(partition_id),
            "--inode",
            inode,
            "--initiator",
            initiator,
        ]
        return self._run_docker(case_dir=case_dir, evidence_dir=evidence_dir, cli_args=args)

    def run_extract(
        self,
        case_name: str,
        partition_id: int,
        inode: str,
        original_path: str | None = None,
        initiator: str = "agent",
    ) -> dict:
        """Extract an inode via TSK icat inside the worker container."""
        case_dir = get_case_dir(case_name)
        evidence_dir = self._load_evidence_dir(case_dir)
        args = [
            "extract",
            "--case-dir",
            "/case",
            "--partition-id",
            str(partition_id),
            "--inode",
            inode,
            "--initiator",
            initiator,
        ]
        if original_path:
            args.extend(["--original-path", original_path])
        return self._run_docker(case_dir=case_dir, evidence_dir=evidence_dir, cli_args=args)

    def run_recmd_key(
        self,
        case_name: str,
        hive_rel_path: str,
        key_path: str,
        initiator: str = "agent",
    ) -> dict:
        """Run targeted RECmd lookup on an extracted Registry hive inside the worker."""
        case_dir = get_case_dir(case_name)
        args = [
            "recmd-key",
            "--case-dir",
            "/case",
            "--hive-path",
            hive_rel_path,
            "--key-path",
            key_path,
            "--initiator",
            initiator,
        ]
        return self._run_docker(case_dir=case_dir, evidence_dir=None, cli_args=args)

    def run_hash_directory(
        self,
        case_name: str,
        partition_id: int,
        path_prefix: str,
        max_files: int = 200,
        initiator: str = "agent",
    ) -> dict:
        """Stream, hash (MD5/SHA-1/SHA-256), and check magic bytes for all files under a path prefix."""
        case_dir = get_case_dir(case_name)
        evidence_dir = self._load_evidence_dir(case_dir)
        args = [
            "hash-dir",
            "--case-dir",
            "/case",
            "--partition-id",
            str(partition_id),
            "--path-prefix",
            path_prefix,
            "--max-files",
            str(max_files),
            "--initiator",
            initiator,
        ]
        return self._run_docker(case_dir=case_dir, evidence_dir=evidence_dir, cli_args=args)

    def run_inspect_archive(
        self,
        case_name: str,
        extracted_file_id: int,
        extract_members: list[str] | None = None,
        max_members: int = 200,
        initiator: str = "agent",
    ) -> dict:
        """Unpack an extracted archive inside the worker, hash/identify members, and optionally extract members."""
        case_dir = get_case_dir(case_name)
        args = [
            "inspect-archive",
            "--case-dir",
            "/case",
            "--extracted-file-id",
            str(extracted_file_id),
            "--max-members",
            str(max_members),
            "--initiator",
            initiator,
        ]
        for member in extract_members or []:
            args.extend(["--extract-member", member])
        return self._run_docker(case_dir=case_dir, evidence_dir=None, cli_args=args)
