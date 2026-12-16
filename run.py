#!/usr/bin/env python3
"""HOMAND launcher.

Run:  python3 run.py   then open http://127.0.0.1:8080

Environment variables:
  HOMAND_PORT          port to listen on (default 8080)
  HOMAND_HOST          host to bind (default 127.0.0.1)
  HOMAND_OPEN_BROWSER  set to 1 to open the default browser when the server is up
"""
import os
import socket
import sys
import threading
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
os.chdir(ROOT)

try:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # noqa
    pass

import uvicorn  # noqa: E402


def _open_browser_when_ready(url, connect_host, port, timeout=40.0):
    """Wait until the server accepts connections, then open the default browser."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((connect_host, port), timeout=0.5):
                break
        except OSError:
            time.sleep(0.25)
    else:
        return
    try:
        import webbrowser
        webbrowser.open(url)
    except Exception:  # noqa
        pass


if __name__ == "__main__":
    port = int(os.environ.get("HOMAND_PORT", "8080"))
    host = os.environ.get("HOMAND_HOST", "127.0.0.1")
    connect_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    url = f"http://{connect_host}:{port}/"
    print("=" * 58)
    print("  HOMAND - OSINT & Security Platform")
    print(f"  {url}")
    print("  Stop with Ctrl+C")
    print("=" * 58)
    sys.stdout.flush()
    if os.environ.get("HOMAND_OPEN_BROWSER", "").strip().lower() in ("1", "true", "yes", "on"):
        threading.Thread(target=_open_browser_when_ready, args=(url, connect_host, port), daemon=True).start()
    uvicorn.run("app.main:app", host=host, port=port, log_level="info")
