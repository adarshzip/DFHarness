"""Configuration, environment loading, and path safety helpers."""

from __future__ import annotations

import os
import re
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(REPO_ROOT / ".env", override=False)

WORKER_IMAGE = os.environ.get("DFHARNESS_WORKER_IMAGE", "dfharness-worker:latest")
_CASE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_EWF_EXT_RE = re.compile(r"^\.(e\d{2}|e[a-z]{2})$", re.IGNORECASE)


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


def sanitize_image_path(raw_path: str) -> Path:
    """Normalize pasted Finder/Terminal paths by stripping quotes, unescaping spaces, and resolving."""
    cleaned = raw_path.strip()
    if len(cleaned) >= 2 and (
        (cleaned[0] == "'" and cleaned[-1] == "'")
        or (cleaned[0] == '"' and cleaned[-1] == '"')
    ):
        cleaned = cleaned[1:-1]
    elif "\\ " in cleaned:
        cleaned = cleaned.replace("\\ ", " ")
    if not cleaned:
        raise ValueError("Image path cannot be empty")
    return Path(cleaned).expanduser().resolve()


def suggest_case_name(image_path: Path) -> str:
    """Derive a safe default case_name from an image filename stem."""
    stem = image_path.stem.strip()
    sanitized = re.sub(r"[^A-Za-z0-9._-]+", "_", stem).strip("._-")
    return sanitized or "case_01"


def inspect_image_path(raw_path: str) -> dict:
    """Validate an image path, suggest a case name, and detect split EWF segments."""
    resolved = sanitize_image_path(raw_path)
    if not resolved.is_file():
        raise FileNotFoundError(f"Disk image not found: {resolved}")

    segments: list[str] = [resolved.name]
    total_size = resolved.stat().st_size

    if _EWF_EXT_RE.match(resolved.suffix):
        stem_lower = resolved.stem.lower()
        found = sorted(
            p
            for p in resolved.parent.iterdir()
            if p.is_file()
            and p.stem.lower() == stem_lower
            and _EWF_EXT_RE.match(p.suffix)
        )
        if found:
            segments = [p.name for p in found]
            total_size = sum(p.stat().st_size for p in found)

    return {
        "resolved_path": str(resolved),
        "suggested_case_name": suggest_case_name(resolved),
        "segments": segments,
        "segment_count": len(segments),
        "total_size_bytes": total_size,
    }


def get_provider_status() -> dict:
    """Return boolean availability of server-side API keys without exposing key values."""
    providers = {
        "openai": bool(os.environ.get("OPENAI_API_KEY")),
        "anthropic": bool(os.environ.get("ANTHROPIC_API_KEY")),
        "gemini": bool(os.environ.get("GEMINI_API_KEY")),
    }
    default_provider = os.environ.get("DFHARNESS_DEFAULT_PROVIDER", "").strip().lower()
    if default_provider not in {"openai", "anthropic", "gemini", "openai_compatible"}:
        default_provider = next(
            (name for name, configured in providers.items() if configured),
            "openai",
        )
    default_models = {
        "openai": "gpt-4o",
        "anthropic": "claude-sonnet-4-5",
        "gemini": "gemini-2.5-pro",
        "openai_compatible": "qwen2.5-coder",
    }
    default_model = os.environ.get("DFHARNESS_DEFAULT_MODEL") or default_models[default_provider]
    return {
        "providers": providers,
        "default_provider": default_provider,
        "default_model": default_model,
    }
