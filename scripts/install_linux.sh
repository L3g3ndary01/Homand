#!/usr/bin/env bash
# HOMAND setup for Linux.
#
#   bash scripts/install_linux.sh                      # Python environment only
#   bash scripts/install_linux.sh --with-system-tools  # also install optional security tools with sudo
#
# After this, start HOMAND with:  ./homand.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PY="$(command -v python3 || true)"
if [ -z "$PY" ]; then
  echo "[!] python3 was not found. Install Python 3.10 or newer first (for example: sudo apt install python3 python3-venv)."
  exit 1
fi
"$PY" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' || {
  echo "[!] Python 3.10 or newer is required (found: $("$PY" --version 2>&1))."
  exit 1
}

echo "[*] Python: $("$PY" --version)"
if [ ! -x .venv/bin/python ]; then
  echo "[*] Creating .venv ..."
  "$PY" -m venv .venv
fi
echo "[*] Installing Python requirements ..."
.venv/bin/python -m pip install -q --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
chmod +x homand.sh 2>/dev/null || true

echo "[+] Python environment is ready."
echo "    Start HOMAND with:  ./homand.sh"

if [ "${1:-}" = "--with-system-tools" ]; then
  TOOLS="nmap sqlmap ffuf hydra nikto masscan exploitdb aircrack-ng"
  echo "[*] Installing optional security tools: $TOOLS"
  if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update && sudo apt-get install -y $TOOLS
  elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y $TOOLS
  elif command -v pacman >/dev/null 2>&1; then
    sudo pacman -S --noconfirm --needed $TOOLS
  else
    echo "[!] Unknown package manager. Install the tools manually: $TOOLS"
  fi
fi
