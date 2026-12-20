# SPDX-License-Identifier: BSD-3-Clause
"""Zero-noise container healthcheck for Veneer services.

Never opens a TCP connection to the honeypot (that would pollute cowrie.json /
beacon.jsonl with 127.0.0.1 sessions every interval). Instead it inspects
/proc/net/tcp{,6} for LISTEN sockets on the persona's configured ports.

Role is selected with VENEER_ROLE = ssh | beacon | elf-emu (unset -> healthy).
Exit 0 = healthy, 1 = unhealthy.
"""

from __future__ import annotations

import configparser
import json
import os
import re
import socket
import stat
import sys
from pathlib import Path

RUNTIME = Path(os.environ.get("VENEER_RUNTIME_DIR", "/opt/veneer/runtime"))
ELF_SOCKET = os.environ.get("VENEER_ELF_SOCKET", "/run/cowrie-elf-emu/emu.sock")


def _listening_ports() -> set[int]:
    ports: set[int] = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(table).read_text(encoding="ascii").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) > 3 and fields[3] == "0A":  # TCP_LISTEN
                ports.add(int(fields[1].rsplit(":", 1)[1], 16))
    return ports


def _profile() -> dict:
    path = Path(os.environ.get("VENEER_PROFILE", RUNTIME / "profile.json"))
    return json.loads(path.read_text(encoding="utf-8"))


def _ssh_ports() -> set[int]:
    cfg_path = Path(
        os.environ.get("VENEER_SSH_CFG")
        or os.environ.get("COWRIE_CFG")
        or next((p for p in (RUNTIME / "ssh.cfg", RUNTIME / "cowrie.cfg") if p.is_file()), RUNTIME / "ssh.cfg")
    )  # same resolution order as scripts/run_cowrie.py
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(cfg_path, encoding="utf-8")
    endpoints = parser.get("ssh", "listen_endpoints", fallback="")
    ports = {int(p) for p in re.findall(r"tcp6?:(\d+)", endpoints)}
    if not ports:
        ports = {int(_profile()["services"]["ssh"]["listen_port"])}
    return ports


def check_ssh() -> str | None:
    missing = _ssh_ports() - _listening_ports()
    return f"ssh not listening on {sorted(missing)}" if missing else None


def check_beacon() -> str | None:
    wanted = {int(p) for p in _profile()["services"].get("beacon_ports", [])}
    missing = wanted - _listening_ports()
    return f"beacon not listening on {sorted(missing)}" if missing else None


def check_elf_emu() -> str | None:
    try:
        if not stat.S_ISSOCK(os.stat(ELF_SOCKET).st_mode):
            return f"{ELF_SOCKET} is not a socket"
    except OSError as exc:
        return f"{ELF_SOCKET} missing: {exc}"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(2.0)
        try:
            s.connect(ELF_SOCKET)
        except OSError as exc:
            return f"cannot connect to {ELF_SOCKET}: {exc}"
    return None


def main() -> int:
    role = os.environ.get("VENEER_ROLE", "").strip()
    checks = {"ssh": check_ssh, "beacon": check_beacon, "elf-emu": check_elf_emu}
    if role not in checks:
        return 0
    try:
        err = checks[role]()
    except Exception as exc:  # noqa: BLE001 - any failure means unhealthy
        err = f"{type(exc).__name__}: {exc}"
    if err:
        print(f"[unhealthy] {role}: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
