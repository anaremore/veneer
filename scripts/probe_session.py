# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""Run shell commands through one honeypot session built like a sensor's:
production fs pickle, honeyfs and operator txtcmds. Prints each command's
output and timing; nothing is logged or sent anywhere.

Usage (repo root):
    PYTHONUTF8=1 cowrie-env/Scripts/python.exe -B scripts/probe_session.py cmds.txt
cmds.txt holds one shell line per line. The persona (hostname, users) is the
repo's, not a sensor's, and no [shell] processes file is loaded, so ps lists
only kernel threads and the session's own processes.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Import this checkout's src/, not an installed or editable cowrie.
sys.path.insert(0, str(ROOT / "src"))
sys.meta_path[:] = [f for f in sys.meta_path if "editable" not in repr(f).lower()]
os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_CONTENTS_PATH"] = str(ROOT / "honeyfs")
os.environ["COWRIE_HONEYPOT_TXTCMDS_PATH"] = str(ROOT / "txtcmds")
os.environ["COWRIE_SHELL_FILESYSTEM"] = str(ROOT / "etc" / "fs.pickle")

from cowrie.shell.protocol import HoneyPotInteractiveProtocol  # noqa: E402
from cowrie.test.fake_server import FakeAvatar, FakeServer  # noqa: E402
from cowrie.test.fake_transport import FakeTransport  # noqa: E402

MAX_OUTPUT = 700


def main(cmd_file: str) -> None:
    lines = Path(cmd_file).read_text(encoding="utf-8").splitlines()
    proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
    transport = FakeTransport("", "31337")
    proto.makeConnection(transport)
    for cmd in (line for line in lines if line.strip()):
        transport.clear()
        started = time.time()
        proto.lineReceived(cmd.encode() + b"\n")
        elapsed = time.time() - started
        out = transport.value().decode("utf-8", "replace").split("\n")[:-1]
        shown = "\n   ".join(out)[:MAX_OUTPUT]
        sys.stdout.write(f"$ {cmd}   [{elapsed:.2f}s]\n   {shown}\n")
    proto.connectionLost()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: probe_session.py <file with one shell line per line>")
    main(sys.argv[1])
