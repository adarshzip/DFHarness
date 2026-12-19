#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

if [[ ! -e .env ]]; then
  (umask 077; set -C; cat .env.example > .env)
fi

echo "Save your changes in TextEdit, then restart DFHarness."
open -e "$PWD/.env"
