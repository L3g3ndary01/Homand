#!/usr/bin/env python3
"""HOMAND launcher. Run:  python3 run.py  then open http://127.0.0.1:8080

Port can be overridden with the HOMAND_PORT environment variable, e.g.
  HOMAND_PORT=8081 python3 run.py
"""
import os

import uvicorn

if __name__ == "__main__":
    port = int(os.environ.get("HOMAND_PORT", "8080"))
    print("=" * 58)
    print("  HOMAND - OSINT Intelligence Platform")
    print(f"  http://127.0.0.1:{port}")
    print("  Stop with Ctrl+C")
    print("=" * 58)
    uvicorn.run("app.main:app", host="127.0.0.1", port=port, log_level="info")
