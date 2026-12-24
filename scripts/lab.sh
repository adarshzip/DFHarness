#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../backend"
export PYTHONPATH="../worker${PYTHONPATH:+:$PYTHONPATH}"
exec .venv/bin/python -m app.lab "$@"
