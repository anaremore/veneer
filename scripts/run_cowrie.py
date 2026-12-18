#!/usr/bin/env python3
"""Cross-platform foreground launcher for the Cowrie H100 honeypot.

Works natively on Windows (`.\cowrie-env\Scripts\python.exe scripts/run_cowrie.py`)
as well as Linux/macOS without requiring Docker.
"""

from __future__ import annotations

import os
import pathlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.chdir(ROOT)
sys.path.insert(0, str(ROOT / "src"))

# Work around Twisted 26.10.0 Windows bug where PureWindowsPath is unimported in filepath.py
import twisted.python.filepath as _tfp

if not hasattr(_tfp, "PureWindowsPath"):
    _tfp.PureWindowsPath = pathlib.PureWindowsPath  # type: ignore[attr-defined]

from twisted.scripts.twistd import run

if __name__ == "__main__":
    for d in ("var/lib/cowrie/downloads", "var/lib/cowrie/tty", "var/log/cowrie"):
        (ROOT / d).mkdir(parents=True, exist_ok=True)
    if len(sys.argv) == 1:
        sys.argv = (
            [sys.argv[0], "-n", "cowrie"]
            if os.name == "nt"
            else [sys.argv[0], "-n", "--pidfile=", "cowrie"]
        )
    run()
