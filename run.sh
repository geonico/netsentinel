#!/usr/bin/env sh
# Start NetSentinel.
#   ./run.sh            real mode (empty inventory; add devices and credentials)
#   ./run.sh --demo     demo mode (seeded with a simulated network)
# Options via environment: HOST=0.0.0.0 PORT=9000 NETSENTINEL_DATA=/var/lib/netsentinel ./run.sh
set -e
cd "$(dirname "$0")"
[ -x .venv/bin/python ] || { echo "Run ./install.sh first"; exit 1; }
if [ "$1" = "--demo" ]; then
  export NETSENTINEL_DEMO=1
  export NETSENTINEL_DATA="${NETSENTINEL_DATA:-data-demo}"
fi
exec .venv/bin/python -m uvicorn app.main:app --host "${HOST:-127.0.0.1}" --port "${PORT:-8000}" --workers 1
