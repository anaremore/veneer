#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Isolated Unix-socket daemon for Unicorn ELF emulation (zero network).

Intended to run under a hardened systemd unit (PrivateNetwork=yes,
ProtectSystem=strict, MemoryMax=192M, CPUQuota=50%). Serializes emulation to
at most 1 concurrent run so untrusted binaries cannot exhaust VPS memory.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import signal
import socket
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from cowrie.shell.elfemu import DEFAULT_SOCKET_PATH, MAX_EMU_ELF_SIZE, EmuResult, emulate_elf  # noqa: E402

MAX_REQ_BYTES = 4 * 1024 * 1024  # 4 MiB JSON (base64 of <= 2 MiB ELF + vfiles)
# The slot is taken before a request body is buffered, so at most one 4 MiB
# read + JSON/base64 decode + emulation is ever in flight; extra clients get
# an immediate "busy" reply without the daemon reading their payload.
_EMU_LOCK = threading.Semaphore(1)
_STOP = threading.Event()


def _send(conn: socket.socket, res: EmuResult) -> None:
    conn.sendall(json.dumps(res.to_dict()).encode("utf-8") + b"\n")


def _handle_client(conn: socket.socket) -> None:
    conn.settimeout(3.0)
    if not _EMU_LOCK.acquire(blocking=False):
        try:
            _send(conn, EmuResult("busy", error="emulator_busy"))
        except OSError:
            pass
        finally:
            conn.close()
        return
    try:
        _serve_locked(conn)
    finally:
        _EMU_LOCK.release()


def _serve_locked(conn: socket.socket) -> None:
    try:
        buf = bytearray()
        while len(buf) < MAX_REQ_BYTES:
            chunk = conn.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in chunk:
                break
        if not buf:
            return
        req = json.loads(buf.decode("utf-8"))
        del buf
        raw = base64.b64decode(req.get("elf_b64", ""))
        if len(raw) > MAX_EMU_ELF_SIZE:
            res = EmuResult("unsupported", error="too_large")
        else:
            vfiles = {
                str(k): base64.b64decode(v)
                for k, v in (req.get("vfiles_b64") or {}).items()
            }
            res = emulate_elf(
                raw,
                argv=list(req.get("argv") or ["./prog"]),
                hostname=str(req.get("hostname") or "dgx-h100-01"),
                cwd=str(req.get("cwd") or "/root"),
                uid=int(req.get("uid", 0)),
                gid=int(req.get("gid", 0)),
                pid=int(req.get("pid", 4217)),
                vfiles=vfiles,
                procs=req.get("procs"),
            )
        _send(conn, res)
    except Exception as exc:
        try:
            _send(conn, EmuResult("error", error=str(exc)))
        except OSError:
            pass
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Hardened Unicorn ELF emulator daemon")
    parser.add_argument("--socket", default=DEFAULT_SOCKET_PATH)
    args = parser.parse_args()

    sock_path = Path(args.socket)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    os.chmod(sock_path, 0o660)
    srv.listen(8)
    srv.settimeout(1.0)

    def _sig(_signum: int, _frame: object) -> None:
        _STOP.set()

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)

    try:
        while not _STOP.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=_handle_client, args=(conn,), daemon=True)
            t.start()
    finally:
        srv.close()
        if sock_path.exists():
            sock_path.unlink()


if __name__ == "__main__":
    main()
