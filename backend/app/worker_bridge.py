"""Subprocess bridge invoking the network-isolated forensic worker container."""

from __future__ import annotations

import json
import subprocess
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app import media, segments
from app.config import WORKER_IMAGE, get_case_dir


class DiskSearch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    evidence_id: str = Field(pattern=r"^E[0-9]+$")
    term: str = Field(min_length=1, max_length=128)
    encoding: Literal["common", "utf-8", "utf-16le", "utf-16be"]
    start: int = Field(ge=0, le=2**53 - 1)
    length: int = Field(ge=1, le=2**31)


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
        evidence_mounts: list[str] | None = None,
    ) -> dict:
        cmd = ["docker", "run", "--rm", "--network", "none"]
        if evidence_mounts is not None:
            cmd.extend(evidence_mounts)
        cmd.extend(
            [
                "-v",
                f"{case_dir}:/case",
                self.worker_image,
                "python3",
                "-m",
                "dfworker.cli",
            ]
        )
        cmd.extend(cli_args)

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            detail = (
                proc.stderr.strip()
                or proc.stdout.strip()
                or f"exit code {proc.returncode}"
            )
            raise WorkerError(f"Worker command failed: {detail}")
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise WorkerError(f"Invalid JSON from worker: {proc.stdout[:500]}") from exc

    def _load_evidence_mounts(self, case_dir: Path, partition_id: int) -> list[str]:
        return self._mounts(case_dir, partition_id=partition_id)

    def _mounts(self, case_dir, *, partition_id=None, evidence_id=None):
        db = case_dir / "case.sqlite"
        if not db.is_file():
            raise FileNotFoundError("Case not found")
        with closing(sqlite3.connect(db)) as conn:
            conn.row_factory = sqlite3.Row
            if evidence_id is not None:
                source = conn.execute(
                    "SELECT * FROM evidence WHERE evidence_id=?", (evidence_id,)
                ).fetchone()
            else:
                source = conn.execute(
                    """SELECT evidence.* FROM evidence JOIN partitions USING(evidence_id)
                    WHERE partitions.id=?""",
                    (partition_id,),
                ).fetchone()
            if source is None:
                raise ValueError("Unknown evidence" if evidence_id else "Unknown partition")
            eid = source["evidence_id"]
            status, mounts = media.inspect(
                conn, source, segments.load_manifest(conn, eid), media.last_check(conn, eid)
            )
            if status != "available":
                raise ValueError(f"{eid} requires the original media and a successful file check. "
                                 "Saved results remain available.")
            return mounts

    def search_disk(self, case_name: str, request: DiskSearch, initiator="human") -> dict:
        folder = get_case_dir(case_name)
        mounts = self._mounts(folder, evidence_id=request.evidence_id)
        return self._run_docker(folder, [
            "search-disk", "--case-dir", "/case", "--initiator", initiator,
            "--request", request.model_dump_json(),
        ], mounts)

    def run_list_dir(
        self,
        case_name: str,
        partition_id: int,
        inode: str | None = None,
        initiator: str = "human",
    ) -> dict:
        """List directory entries via TSK fls inside the worker container."""
        case_dir = get_case_dir(case_name)
        evidence_mounts = self._load_evidence_mounts(case_dir, partition_id)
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
        return self._run_docker(
            case_dir=case_dir, evidence_mounts=evidence_mounts, cli_args=args
        )

    def run_istat(
        self,
        case_name: str,
        partition_id: int,
        inode: str,
        initiator: str = "human",
    ) -> dict:
        """Inspect inode metadata via TSK istat inside the worker container."""
        case_dir = get_case_dir(case_name)
        evidence_mounts = self._load_evidence_mounts(case_dir, partition_id)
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
        return self._run_docker(
            case_dir=case_dir, evidence_mounts=evidence_mounts, cli_args=args
        )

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
        evidence_mounts = self._load_evidence_mounts(case_dir, partition_id)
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
        return self._run_docker(
            case_dir=case_dir, evidence_mounts=evidence_mounts, cli_args=args
        )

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
        return self._run_docker(case_dir=case_dir, evidence_mounts=None, cli_args=args)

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
        evidence_mounts = self._load_evidence_mounts(case_dir, partition_id)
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
        return self._run_docker(
            case_dir=case_dir, evidence_mounts=evidence_mounts, cli_args=args
        )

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
        return self._run_docker(case_dir=case_dir, evidence_mounts=None, cli_args=args)
