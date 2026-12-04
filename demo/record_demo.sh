#!/usr/bin/env sh
# Record the NetSentinel demo video. Run ../install.sh first.
# Extra options are passed through, e.g.: demo/record_demo.sh --speed 1.3 --headed
set -e
cd "$(dirname "$0")/.."
[ -x .venv/bin/python ] || { echo "Run ./install.sh first"; exit 1; }
if ! .venv/bin/python -c "import playwright" 2>/dev/null; then
  echo "Installing the Playwright recorder (one time) ..."
  .venv/bin/python -m pip install -r demo/requirements-demo.txt
fi
.venv/bin/python -m playwright install chromium
.venv/bin/python demo/record_demo.py "$@" || {
  echo
  echo "If Chromium failed to start with missing libraries (Linux), run once:"
  echo "  sudo .venv/bin/python -m playwright install-deps chromium"
  exit 1
}
