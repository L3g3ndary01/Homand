#!/usr/bin/env bash
# HOMAND launcher for Linux / macOS.
#   ./homand.sh              start HOMAND on http://127.0.0.1:8080 and open the browser
#   HOMAND_PORT=8081 ./homand.sh
#   HOMAND_OPEN_BROWSER=0 ./homand.sh    (do not open a browser; useful on servers)
set -euo pipefail

cd "$(dirname "$0")"

PY="${HOMAND_PYTHON:-python3}"
if [ ! -x .venv/bin/python ]; then
  echo "[*] First run: creating the Python environment (.venv) and installing requirements..."
  "$PY" -m venv .venv
  .venv/bin/python -m pip install -q --upgrade pip
  .venv/bin/python -m pip install -r requirements.txt
fi

export HOMAND_OPEN_BROWSER="${HOMAND_OPEN_BROWSER:-1}"
exec .venv/bin/python run.py "$@"
