#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 <image_path> <case_name>" >&2
  exit 1
fi

RAW_IMAGE_PATH="$1"
CASE_NAME="$2"

if [ ! -f "$RAW_IMAGE_PATH" ]; then
  echo "Error: disk image not found: $RAW_IMAGE_PATH" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ABS_IMAGE="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$RAW_IMAGE_PATH")"
IMAGE_DIR="$(dirname "$ABS_IMAGE")"
IMAGE_FILE="$(basename "$ABS_IMAGE")"
CASE_DIR="$REPO_ROOT/cases/$CASE_NAME"

mkdir -p "$CASE_DIR"

exec docker run --rm \
  --network none \
  -v "$IMAGE_DIR:/evidence:ro" \
  -v "$CASE_DIR:/case" \
  dfharness-worker:latest \
  python3 -m dfworker.cli intake \
  --image "/evidence/$IMAGE_FILE" \
  --case-dir /case \
  --case-name "$CASE_NAME"
