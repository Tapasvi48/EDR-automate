#!/usr/bin/env bash
# One-command start for the External ASM site (separate port, separate DB).
set -e
cd "$(dirname "$0")/.."
PORT="${EASM_PORT:-8770}"
# demo: point asset-context at the console sample DB if present (read-only, optional)
if [ "$1" = "--demo" ]; then export EASM_DEMO=1; [ -f data/demo.db ] && export EASM_CONSOLE_DB="$(pwd)/data/demo.db"; fi
exec .venv/bin/uvicorn easm.server:app --host 127.0.0.1 --port "$PORT"
