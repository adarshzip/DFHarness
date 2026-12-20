"""Audit logging and cryptographic hashing helpers."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import shlex
import sqlite3
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with Z suffix."""
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def hash_bytes_all(data: bytes) -> dict[str, str]:
    """Compute MD5, SHA-1, and SHA-256 hex digests of raw bytes."""
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def hash_file_all(path: Path) -> dict[str, str]:
    """Stream-compute MD5, SHA-1, and SHA-256 hex digests of a file."""
    md5_h = hashlib.md5()
    sha1_h = hashlib.sha1()
    sha256_h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            md5_h.update(chunk)
            sha1_h.update(chunk)
            sha256_h.update(chunk)
    return {
        "md5": md5_h.hexdigest(),
        "sha1": sha1_h.hexdigest(),
        "sha256": sha256_h.hexdigest(),
    }


def sha256_file(path: Path) -> str:
    """Stream-compute SHA-256 hex digest of a file."""
    return hash_file_all(path)["sha256"]


@dataclass(frozen=True)
class CommandResult:
    """Result of an audited subprocess invocation."""

    audit_id: int
    exit_code: int
    stdout: bytes
    stderr: bytes
    output_sha256: str
    duration_ms: int


class AuditedRunner:
    """Runs external forensic binaries and records every invocation in audit_log."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        case_id: str,
        initiator: str = "intake",
        evidence_id: str | None = None,
    ) -> None:
        self.conn = conn
        self.case_id = case_id
        self.initiator = initiator
        self.evidence_id = evidence_id
        self.extracted_count = 0
        self.cancel_file: Path | None = None
        self.directory_cache: dict[tuple[str, ...], CommandResult] = {}

    def check_cancelled(self) -> None:
        if self.cancel_file and self.cancel_file.exists():
            raise InterruptedError("Intake stopped by user")

    def record_custom(
        self,
        tool_name: str,
        command_line: str,
        args_obj: dict | list,
        exit_code: int,
        output_bytes: bytes,
        duration_ms: int,
        output_path: str | None = None,
    ) -> int:
        """Append a pre-executed or composite forensic action to audit_log."""
        cur = self.conn.execute(
            """
            INSERT INTO audit_log (
                case_id, evidence_id, timestamp_utc, initiator, tool_name, command_line,
                args_json, exit_code, output_sha256, output_path, duration_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                self.case_id,
                self.evidence_id,
                utc_now_iso(),
                self.initiator,
                tool_name,
                command_line,
                json.dumps(args_obj),
                exit_code,
                sha256_bytes(output_bytes),
                output_path,
                duration_ms,
            ),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def run(
        self,
        tool_name: str,
        cmd: list[str],
        output_path: Path | None = None,
        hash_file: Path | None = None,
        stdout_to_file: Path | None = None,
    ) -> CommandResult:
        """Execute a command and append a row to audit_log.

        If stdout_to_file is set, stdout is streamed directly to that path and hashed.
        If hash_file is provided and exists after execution, output_sha256 hashes that
        file; otherwise it hashes stdout.
        """
        self.check_cancelled()
        started = time.monotonic()
        timestamp_utc = utc_now_iso()

        if stdout_to_file is not None:
            stdout_to_file.parent.mkdir(parents=True, exist_ok=True)
            with stdout_to_file.open("wb") as out_fh:
                proc = subprocess.run(
                    cmd, stdout=out_fh, stderr=subprocess.PIPE, check=False
                )
            stdout_bytes = b""
            stderr_bytes = proc.stderr
            target_hash_path = hash_file or stdout_to_file
            output_path = output_path or stdout_to_file
        else:
            proc = subprocess.run(cmd, capture_output=True, check=False)
            stdout_bytes = proc.stdout
            stderr_bytes = proc.stderr
            target_hash_path = hash_file

        duration_ms = int((time.monotonic() - started) * 1000)

        if target_hash_path is not None and target_hash_path.is_file():
            output_sha256 = sha256_file(target_hash_path)
        else:
            output_sha256 = sha256_bytes(stdout_bytes)

        cur = self.conn.execute(
            """
            INSERT INTO audit_log (
                case_id, evidence_id, timestamp_utc, initiator, tool_name, command_line,
                args_json, exit_code, output_sha256, output_path, duration_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                self.case_id,
                self.evidence_id,
                timestamp_utc,
                self.initiator,
                tool_name,
                shlex.join(cmd),
                json.dumps(cmd),
                proc.returncode,
                output_sha256,
                str(output_path) if output_path is not None else None,
                duration_ms,
            ),
        )
        self.conn.commit()
        audit_id = int(cur.lastrowid)

        return CommandResult(
            audit_id=audit_id,
            exit_code=proc.returncode,
            stdout=stdout_bytes,
            stderr=stderr_bytes,
            output_sha256=output_sha256,
            duration_ms=duration_ms,
        )
