#!/usr/bin/env bash
set -euo pipefail

BUILD_WORKER=0
for arg in "$@"; do
  case "$arg" in
    --build-worker)
      BUILD_WORKER=1
      ;;
    -h|--help)
      echo "Usage: $0 [--build-worker]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--build-worker]" >&2
      exit 1
      ;;
  esac
done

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

cleanup() {
  local exit_code=$?
  trap - INT TERM EXIT
  if [ -n "$FRONTEND_PID" ] && kill -0 "$FRONTEND_PID" 2>/dev/null; then
    kill "$FRONTEND_PID" 2>/dev/null || true
    wait "$FRONTEND_PID" 2>/dev/null || true
  fi
  if [ -n "$BACKEND_PID" ] && kill -0 "$BACKEND_PID" 2>/dev/null; then
    kill "$BACKEND_PID" 2>/dev/null || true
    wait "$BACKEND_PID" 2>/dev/null || true
  fi
  exit "$exit_code"
}

trap cleanup INT TERM EXIT

(
  cd "$BACKEND_DIR"
  exec "$BACKEND_DIR/.venv/bin/uvicorn" app.main:app --host 127.0.0.1 --port 8000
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

if [ "$READY" -eq 1 ]; then
  echo ""
  echo "DFHarness is running:"
  echo "  Workbench UI : http://localhost:5173"
  echo "  Backend API  : http://127.0.0.1:8000"
  echo "Press Ctrl+C to stop."
  echo ""
else
  echo "[warn] Backend health check did not respond within 15s; check logs above." >&2
fi

wait "$BACKEND_PID" "$FRONTEND_PID"
