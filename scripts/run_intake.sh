#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 <image_path> <case_name> [--add] [--deep-scan]" >&2
  exit 1
fi

RAW_IMAGE_PATH="$1"
CASE_NAME="$2"

if [[ ! "$CASE_NAME" =~ ^[A-Za-z0-9._-]+$ || "$CASE_NAME" == "." || "$CASE_NAME" == ".." ]]; then
  echo "Invalid case name" >&2
  exit 1
fi

if [ ! -f "$RAW_IMAGE_PATH" ]; then
  echo "Error: disk image not found: $RAW_IMAGE_PATH" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ABS_IMAGE="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$RAW_IMAGE_PATH")"
CASE_DIR="$REPO_ROOT/cases/$CASE_NAME"
mkdir -p "$CASE_DIR"

# Use the same EWF alias mapping as interactive intake, including later browsing.
exec env PYTHONPATH="$REPO_ROOT/backend" python3 - "$ABS_IMAGE" "$CASE_DIR" "${@:3}" <<'PYTHON'
import json
import os
import sqlite3
import subprocess
import sys
import uuid
from contextlib import closing
from pathlib import Path

from app import segments

image, folder = map(Path, sys.argv[1:3])
try:
    mapping = segments.manifest(image)
    mounts = segments.mount_args(image, mapping)
except (OSError, ValueError) as exc:
    sys.exit(str(exc))
job = str(uuid.uuid4())
cmd = [
    "docker", "run", "--rm", "--network", "none",
    "-e", f"DFHARNESS_HOST_CTIME_NS={image.stat().st_ctime_ns}",
    "--name", f"dfharness-intake-{job}", "-e", f"DFHARNESS_INTAKE_JOB={job}", *mounts,
    "-v", f"{folder}:/case", os.environ.get("DFHARNESS_WORKER_IMAGE", "dfharness-worker:latest"),
    "python3", "-m", "dfworker.cli", "intake", "--image", f"/evidence/{image.name}",
    "--case-dir", "/case", "--case-name", folder.name, "--host-path", str(image),
]
for option in sys.argv[3:]:
    if option not in ("--add","--deep-scan"):
        sys.exit(f"Unknown option {option}")
    cmd.append(option)
manifest = folder / f".segments-{job}"
if mapping:
    manifest.write_text(json.dumps(mapping))
print(f"Intake job {job}", file=sys.stderr)
result = subprocess.run(cmd, stdout=subprocess.PIPE)
if mapping and result.returncode == 0:
    eid = json.loads(result.stdout)["evidence_id"]
    with closing(sqlite3.connect(folder / "case.sqlite")) as db:
        if not segments.load_manifest(db, eid):
            segments.save_manifest(folder, eid, mapping)
    manifest.unlink(missing_ok=True)
sys.stdout.buffer.write(result.stdout)
sys.exit(result.returncode)
PYTHON
