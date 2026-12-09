"""Configuration and path safety helpers."""

from __future__ import annotations

import os
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKER_IMAGE = os.environ.get("DFHARNESS_WORKER_IMAGE", "dfharness-worker:latest")
_CASE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def get_cases_dir() -> Path:
    """Return the root cases directory, allowing override via DFHARNESS_CASES_DIR."""
    override = os.environ.get("DFHARNESS_CASES_DIR")
    if override:
        return Path(override).resolve()
    return (REPO_ROOT / "cases").resolve()


def validate_case_name(case_name: str) -> str:
    """Validate case_name against path traversal and unsafe characters."""
    if not case_name or case_name in {".", ".."} or not _CASE_NAME_RE.match(case_name):
        raise ValueError(f"Invalid case_name: {case_name!r}")
    return case_name


def get_case_dir(case_name: str) -> Path:
    """Resolve and verify the host directory for a case."""
    safe_name = validate_case_name(case_name)
    cases_root = get_cases_dir()
    case_dir = (cases_root / safe_name).resolve()
    case_dir.relative_to(cases_root)
    return case_dir
