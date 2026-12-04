#!/usr/bin/env sh
# Start NetSentinel. Override with HOST=0.0.0.0 PORT=9000 ./run.sh
set -e
cd "$(dirname "$0")"
[ -x .venv/bin/python ] || { echo "Run ./install.sh first"; exit 1; }
exec .venv/bin/python -m uvicorn app.main:app --host "${HOST:-127.0.0.1}" --port "${PORT:-8000}"
