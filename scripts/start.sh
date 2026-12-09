#!/usr/bin/env bash
set -euo pipefail

BUILD_WORKER=0
POSITIONAL=()
for arg in "$@"; do
  case "$arg" in
    --build-worker)
      BUILD_WORKER=1
      ;;
    -h|--help)
      echo "Usage: $0 [--build-worker] [image_path] [case_name]"
      exit 0
      ;;
    *)
      POSITIONAL+=("$arg")
      ;;
  esac
done

IMAGE_ARG="${POSITIONAL[0]:-}"
CASE_ARG="${POSITIONAL[1]:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BACKEND_DIR="$REPO_ROOT/backend"
FRONTEND_DIR="$REPO_ROOT/frontend"
WORKER_IMAGE="${DFHARNESS_WORKER_IMAGE:-dfharness-worker:latest}"

if [ ! -x "$BACKEND_DIR/.venv/bin/uvicorn" ]; then
  echo "[setup] Creating backend virtual environment..."
  python3 -m venv "$BACKEND_DIR/.venv"
  "$BACKEND_DIR/.venv/bin/pip" install -e "$BACKEND_DIR[dev]"
fi

if [ ! -x "$FRONTEND_DIR/node_modules/.bin/vite" ]; then
  echo "[setup] Installing frontend dependencies..."
  (cd "$FRONTEND_DIR" && npm install)
fi

if ! docker info >/dev/null 2>&1; then
  echo "[warn] Docker daemon is not running. Image intake and TSK container calls require Docker." >&2
elif [ "$BUILD_WORKER" -eq 1 ]; then
  echo "[setup] Building $WORKER_IMAGE..."
  docker build -t "$WORKER_IMAGE" "$REPO_ROOT/worker"
elif ! docker image inspect "$WORKER_IMAGE" >/dev/null 2>&1; then
  echo "[warn] Worker image '$WORKER_IMAGE' not found. Build it with:" >&2
  echo "       docker build -t $WORKER_IMAGE ./worker" >&2
  echo "       or run: $0 --build-worker" >&2
fi

BACKEND_PID=""
FRONTEND_PID=""
MONITOR_PID=""

cleanup() {
  local exit_code=$?
  trap - INT TERM EXIT
  for pid in "$MONITOR_PID" "$FRONTEND_PID" "$BACKEND_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  exit "$exit_code"
}

trap cleanup INT TERM EXIT

(
  cd "$BACKEND_DIR"
  exec "$BACKEND_DIR/.venv/bin/uvicorn" app.main:app --host 127.0.0.1 --port 8000 --reload
) &
BACKEND_PID=$!

(
  cd "$FRONTEND_DIR"
  exec "$FRONTEND_DIR/node_modules/.bin/vite" --host 127.0.0.1 --port 5173
) &
FRONTEND_PID=$!

READY=0
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:8000/api/health" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.5
done

TARGET_CASE=""
if [ "$READY" -eq 1 ] && [ -n "$IMAGE_ARG" ]; then
  RESOLVED_INFO="$(
    PYTHONPATH="$BACKEND_DIR" "$BACKEND_DIR/.venv/bin/python" -c '
import json, sys
from app.config import get_case_dir, inspect_image_path, validate_case_name
info = inspect_image_path(sys.argv[1])
case_name = validate_case_name(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2] else info["suggested_case_name"]
case_dir = get_case_dir(case_name)
print(json.dumps({
    "resolved_path": info["resolved_path"],
    "case_name": case_name,
    "exists": (case_dir / "case.sqlite").is_file(),
}))
' "$IMAGE_ARG" "$CASE_ARG"
  )"
  TARGET_CASE="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["case_name"])' "$RESOLVED_INFO")"
  ALREADY_EXISTS="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["exists"])' "$RESOLVED_INFO")"
  RESOLVED_PATH="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["resolved_path"])' "$RESOLVED_INFO")"

  if [ "$ALREADY_EXISTS" = "True" ]; then
    echo "[intake] Case '$TARGET_CASE' already exists; skipping re-intake."
  else
    JOB_JSON="$(
      python3 -c '
import json, sys, urllib.request
req = urllib.request.Request(
    "http://127.0.0.1:8000/api/cases/intake/start",
    data=json.dumps({"image_path": sys.argv[1], "case_name": sys.argv[2]}).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=15) as resp:
    print(resp.read().decode("utf-8"))
' "$RESOLVED_PATH" "$TARGET_CASE"
    )"
    JOB_ID="$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["job_id"])' "$JOB_JSON")"
    echo "[intake] Started background intake job $JOB_ID for case '$TARGET_CASE'."
    (
      python3 -c '
import json, time, urllib.request, sys
job_id = sys.argv[1]
seen = 0
while True:
    time.sleep(1.5)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:8000/api/cases/intake/jobs/{job_id}", timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        break
    logs = data.get("logs", [])
    for line in logs[seen:]:
        print(line, flush=True)
    seen = len(logs)
    if data["status"] == "completed":
        print(f"[intake] Case \x27{data[\"case_name\"]}\x27 is ready.", flush=True)
        break
    if data["status"] == "failed":
        print(f"[intake] Failed: {data.get(\"error\")}", file=sys.stderr, flush=True)
        break
' "$JOB_ID"
    ) &
    MONITOR_PID=$!
  fi
fi

if [ "$READY" -eq 1 ]; then
  echo ""
  echo "DFHarness is running:"
  if [ -n "$TARGET_CASE" ]; then
    echo "  Workbench UI : http://localhost:5173/?case=$TARGET_CASE"
  else
    echo "  Workbench UI : http://localhost:5173"
  fi
  echo "  Backend API  : http://127.0.0.1:8000"
  echo "Press Ctrl+C to stop."
  echo ""
else
  echo "[warn] Backend health check did not respond within 15s; check logs above." >&2
fi

wait "$BACKEND_PID" "$FRONTEND_PID"
