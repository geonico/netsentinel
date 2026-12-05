#!/usr/bin/env sh
# Create a private virtualenv in ./.venv and install NetSentinel's dependencies.
set -e
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null 2>&1 || { echo "Python 3.9+ is required (set PYTHON=/path/to/python3)"; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || { echo "Python 3.9+ is required"; exit 1; }
if [ ! -d .venv ]; then
  "$PY" -m venv .venv || { echo "venv failed. On Debian/Ubuntu: sudo apt install python3-venv"; exit 1; }
fi
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
echo
echo "Installed. Start it with: ./run.sh   (or ./run.sh --demo for the sample network)"
echo "Then open http://127.0.0.1:8000 and sign in as admin with the password printed on first start."
