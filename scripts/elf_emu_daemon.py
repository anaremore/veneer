#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Isolated Unix-socket daemon for Unicorn ELF emulation (zero network).

Intended to run under a hardened systemd unit (PrivateNetwork=yes,
MemoryMax=192M, CPUQuota=50%) as its own unprivileged user that cannot read
``runtime/`` or ``data/``.

Architecture: one single-threaded ``selectors`` supervisor.

* The supervisor owns every client socket. It never runs untrusted code and
  never parses a request body: it only frames bytes.
* A connection that sends nothing and closes (``docker/healthcheck.py``) is
  dropped on EOF; it never touches the queue or the worker slot.
* A request is queued only after its header and body arrived in full. The wait
  queue holds at most 4 jobs (FIFO, 1.5 s queue deadline, at most 1 pending job
  per source key when the client supplies one). Overflow gets ``busy``.
* Exactly one job runs at a time, each in a fresh ``os.fork()`` child (POSIX)
  with ``RLIMIT_CPU`` / ``RLIMIT_FSIZE`` / ``RLIMIT_NPROC`` set and a 2.2 s
  parent-side ``SIGKILL`` deadline. Unicorn state therefore never survives a
  job. ``RLIMIT_AS`` is deliberately left alone (Unicorn's TCG JIT needs
  virtual address space); physical memory is bounded by the cgroup
  (``MemoryMax=192M``).
* Without ``os.fork`` (Windows dev boxes) jobs run inline in the supervisor,
  one at a time; ``emulate_elf`` has its own instruction/time limits.

Wire protocol (client -> daemon), both forms are accepted:

* Framed: ``>IB`` header (u32 body length, u8 source-key length), the source
  key bytes (UTF-8, <= 64), then the JSON body. The first header byte is always
  ``0x00`` because the body is capped at 4 MiB.
* Legacy line: one JSON object terminated by ``\\n`` (or EOF); its first byte is
  ``{``. It carries no source key.

The reply is always one JSON line (``EmuResult.to_dict()``), then close.
"""

from __future__ import annotations

import argparse
import base64
import collections
import contextlib
import json
import os
import selectors
import signal
import socket
import stat
import struct
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from cowrie.shell.elfemu import (  # noqa: E402
    DEFAULT_SOCKET_PATH,
    MAX_EMU_ELF_SIZE,
    EmuResult,
    emulate_elf,
)

try:
    import resource
except ImportError:  # pragma: no cover - Windows
    resource = None  # type: ignore[assignment]

MAX_REQ_BYTES = 4 * 1024 * 1024  # 4 MiB JSON (base64 of <= 2 MiB ELF + vfiles)
MAX_RESP_BYTES = 1024 * 1024
MAX_KEY_BYTES = 64

HEADER_TIMEOUT = 1.0  # first byte(s) / frame header must arrive within this
READ_TIMEOUT = 3.0  # whole request must arrive within this
WRITE_TIMEOUT = 2.0  # client must drain the reply within this
QUEUE_MAX = 4
QUEUE_DEADLINE = 1.5
WORKER_DEADLINE = 2.2
MAX_READERS = 8  # connections still sending their request
TICK = 0.1

CPU_LIMIT_SECONDS = 3

HAVE_FORK = hasattr(os, "fork")
_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)
_FRAME = struct.Struct(">IB")

_READING, _QUEUED, _RUNNING, _WRITING = "reading", "queued", "running", "writing"
_MORE, _READY, _BAD, _EMPTY = "more", "ready", "bad", "empty"


def _log(msg: str) -> None:
    print(f"[elf-emu] {msg}", file=sys.stderr, flush=True)


def _encode(res: EmuResult) -> bytes:
    return json.dumps(res.to_dict()).encode("utf-8") + b"\n"


def _execute_request(payload: bytes) -> bytes:
    """Decode one JSON request, emulate it, return the reply line. Never raises."""
    try:
        req = json.loads(payload.decode("utf-8"))
        if not isinstance(req, dict):
            raise ValueError("request is not an object")
        raw = base64.b64decode(req.get("elf_b64", ""))
        if len(raw) > MAX_EMU_ELF_SIZE:
            return _encode(EmuResult("unsupported", error="too_large"))
        vfiles = {
            str(k): base64.b64decode(v)
            for k, v in (req.get("vfiles_b64") or {}).items()
        }
        res = emulate_elf(
            raw,
            argv=list(req.get("argv") or ["./prog"]),
            hostname=str(req.get("hostname") or "localhost"),
            cwd=str(req.get("cwd") or "/root"),
            uid=int(req.get("uid", 0)),
            gid=int(req.get("gid", 0)),
            pid=int(req.get("pid", 4217)),
            vfiles=vfiles,
            procs=req.get("procs"),
        )
    except Exception as exc:  # noqa: BLE001 - never let a job crash the worker
        res = EmuResult("error", error=type(exc).__name__)
    return _encode(res)


# --------------------------------------------------------------------------- workers
def _apply_child_limits(nproc_zero: bool) -> None:
    """Best-effort rlimits for a fork-per-job worker."""
    if resource is None:
        return
    limits = [
        ("RLIMIT_CPU", (CPU_LIMIT_SECONDS, CPU_LIMIT_SECONDS)),
        ("RLIMIT_FSIZE", (0, 0)),
        ("RLIMIT_CORE", (0, 0)),
    ]
    if nproc_zero:
        limits.append(("RLIMIT_NPROC", (0, 0)))
    for name, value in limits:
        rlim = getattr(resource, name, None)
        if rlim is None:
            continue
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(rlim, value)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def _worker_main(wfd: int, payload: bytes, nproc_zero: bool) -> None:
    """Runs in the forked child; never returns."""
    code = 0
    try:
        os.closerange(3, wfd)
        os.closerange(wfd + 1, 4096)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        _apply_child_limits(nproc_zero)
        _write_all(wfd, _execute_request(payload))
    except BaseException:  # noqa: BLE001
        code = 1
    finally:
        os._exit(code)


def _probe_nproc_zero() -> bool:
    """True if a worker may run with RLIMIT_NPROC=0 and still emulate.

    Unicorn starts helper threads (emulation timeout timer, TCG), and thread
    creation counts against RLIMIT_NPROC for non-root users. Rather than guess,
    run a one-instruction emulation in a throwaway child with the limit set.
    """
    mode = os.environ.get("VENEER_EMU_NPROC", "auto").strip().lower()
    if mode in {"0", "off", "no", "false"}:
        return False
    if mode in {"1", "on", "yes", "true"}:
        return True
    if not HAVE_FORK or resource is None or not hasattr(resource, "RLIMIT_NPROC"):
        return False
    pid = os.fork()
    if pid == 0:
        code = 0
        try:
            resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
            try:
                from unicorn import UC_ARCH_X86, UC_MODE_64, Uc
            except ImportError:
                os._exit(0)  # emulator unavailable anyway; limit is harmless
            uc = Uc(UC_ARCH_X86, UC_MODE_64)
            uc.mem_map(0x1000, 0x1000)
            uc.mem_write(0x1000, b"\x90")
            uc.emu_start(0x1000, 0x1001, timeout=200_000, count=1)
        except BaseException:  # noqa: BLE001
            code = 2
        finally:
            os._exit(code)
    deadline = time.monotonic() + 5.0
    status = None
    while time.monotonic() < deadline:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
        time.sleep(0.02)
    try:
        os.kill(pid, _SIGKILL)
        os.waitpid(pid, 0)
    except OSError:
        pass
    return False


class _Worker:
    __slots__ = ("buf", "conn", "pid", "rfd", "started")

    def __init__(self, pid: int, rfd: int, conn: _Conn) -> None:
        self.pid = pid
        self.rfd = rfd
        self.conn = conn
        self.started = time.monotonic()
        self.buf = bytearray()


class _Conn:
    __slots__ = (
        "buf",
        "closed",
        "created",
        "deadline",
        "hdr",
        "key",
        "mode",
        "need",
        "out",
        "payload",
        "sock",
        "state",
    )

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.state = _READING
        self.buf = bytearray()
        self.mode: str | None = None  # "line" | "frame"
        self.need: int | None = None
        self.hdr = 0
        self.key: str | None = None
        self.payload = b""
        self.created = time.monotonic()
        self.deadline = self.created + HEADER_TIMEOUT
        self.out = b""
        self.closed = False


def _advance(c: _Conn, eof: bool) -> str:
    """Decide whether ``c.buf`` holds a complete request. Never parses the JSON body."""
    buf = c.buf
    if not buf:
        return _EMPTY if eof else _MORE
    if c.mode is None:
        if buf[0] == 0x7B:  # '{'
            c.mode = "line"
        elif buf[0] == 0x00:
            c.mode = "frame"
        else:
            return _BAD
    if c.mode == "line":
        c.deadline = c.created + READ_TIMEOUT
        end = buf.find(b"\n")
        if end >= 0:
            c.payload = bytes(buf[:end])
            return _READY
        if eof:
            c.payload = bytes(buf)
            return _READY
        return _BAD if len(buf) >= MAX_REQ_BYTES else _MORE
    if c.need is None:
        if len(buf) < _FRAME.size:
            return _BAD if eof else _MORE
        length, klen = _FRAME.unpack_from(buf)
        if not 0 < length <= MAX_REQ_BYTES or klen > MAX_KEY_BYTES:
            return _BAD
        c.hdr = _FRAME.size + klen
        c.need = c.hdr + length
        c.deadline = c.created + READ_TIMEOUT
    if len(buf) >= c.need:
        key = bytes(buf[_FRAME.size:c.hdr])
        c.key = key.decode("utf-8", "replace") if key else None
        c.payload = bytes(buf[c.hdr:c.need])
        return _READY
    return _BAD if eof else _MORE


class Supervisor:
    """Single-threaded accept/queue/dispatch loop around a listening socket."""

    def __init__(self, listener: socket.socket, *, nproc_zero: bool = False) -> None:
        self.listener = listener
        self.nproc_zero = nproc_zero
        self.sel = selectors.DefaultSelector()
        self.readers: set[_Conn] = set()
        self.queue: collections.deque[_Conn] = collections.deque()
        self.writers: set[_Conn] = set()
        self.active: _Worker | None = None
        self.stop = False
        listener.setblocking(False)
        self.sel.register(listener, selectors.EVENT_READ, None)

    # ----------------------------------------------------------------- main loop
    def run(self) -> None:
        try:
            while not self.stop:
                busy = bool(self.readers or self.queue or self.active or self.writers)
                for key, mask in self.sel.select(TICK if busy else 0.5):
                    data = key.data
                    if data is None:
                        self._accept()
                    elif isinstance(data, _Worker):
                        self._on_worker_readable(data)
                    elif not data.closed:
                        if mask & selectors.EVENT_WRITE:
                            self._on_writable(data)
                        elif data.state == _READING:
                            self._on_readable(data)
                self._expire(time.monotonic())
                self._dispatch()
        finally:
            self.shutdown()

    def shutdown(self) -> None:
        if self.active is not None:
            self._finish_worker(killed=True)
        for c in list(self.readers) + list(self.queue) + list(self.writers):
            self._close(c)
        with contextlib.suppress(KeyError, ValueError):
            self.sel.unregister(self.listener)
        self.sel.close()

    # ----------------------------------------------------------------- accept/read
    def _accept(self) -> None:
        while True:
            try:
                sock, _ = self.listener.accept()
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            sock.setblocking(False)
            c = _Conn(sock)
            if len(self.readers) >= MAX_READERS:
                self._reply(c, EmuResult("busy", error="emulator_busy"))
                continue
            self.readers.add(c)
            self.sel.register(sock, selectors.EVENT_READ, c)

    def _on_readable(self, c: _Conn) -> None:
        eof = False
        try:
            chunk = c.sock.recv(65536)
            if not chunk:
                eof = True
            else:
                c.buf.extend(chunk)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            self._close(c)
            return
        verdict = _advance(c, eof)
        if verdict == _MORE:
            return
        if verdict == _EMPTY:  # 0-byte connection (healthcheck): no queue, no lock
            self._close(c)
        elif verdict == _BAD:
            self._reply(c, EmuResult("error", error="bad_request"))
        else:
            self._enqueue(c)

    def _enqueue(self, c: _Conn) -> None:
        self._stop_reading(c)
        c.buf = bytearray()
        if len(self.queue) >= QUEUE_MAX or (
            c.key is not None and any(q.key == c.key for q in self.queue)
        ):
            self._reply(c, EmuResult("busy", error="emulator_busy"))
            return
        c.state = _QUEUED
        c.deadline = time.monotonic() + QUEUE_DEADLINE
        self.queue.append(c)

    def _stop_reading(self, c: _Conn) -> None:
        self.readers.discard(c)
        with contextlib.suppress(KeyError, ValueError, OSError):
            self.sel.unregister(c.sock)

    # ----------------------------------------------------------------- dispatch
    def _dispatch(self) -> None:
        while self.active is None and self.queue:
            c = self.queue.popleft()
            if c.closed:
                continue
            if HAVE_FORK:
                self._spawn(c)
            else:
                self._run_inline(c)

    def _run_inline(self, c: _Conn) -> None:
        c.state = _RUNNING
        self._send_raw(c, _execute_request(c.payload))

    def _spawn(self, c: _Conn) -> None:
        c.state = _RUNNING
        rfd, wfd = os.pipe()
        try:
            pid = os.fork()
        except OSError:
            os.close(rfd)
            os.close(wfd)
            self._reply(c, EmuResult("error", error="fork_failed"))
            return
        if pid == 0:
            _worker_main(wfd, c.payload, self.nproc_zero)  # never returns
        os.close(wfd)
        os.set_blocking(rfd, False)
        c.payload = b""
        worker = _Worker(pid, rfd, c)
        self.active = worker
        self.sel.register(rfd, selectors.EVENT_READ, worker)

    def _on_worker_readable(self, w: _Worker) -> None:
        try:
            chunk = os.read(w.rfd, 65536)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            chunk = b""
        if not chunk:
            self._finish_worker(killed=False)
            return
        w.buf.extend(chunk)
        if len(w.buf) > MAX_RESP_BYTES:
            self._finish_worker(killed=True, oversized=True)

    def _finish_worker(self, *, killed: bool, oversized: bool = False) -> None:
        w = self.active
        if w is None:
            return
        self.active = None
        with contextlib.suppress(KeyError, ValueError, OSError):
            self.sel.unregister(w.rfd)
        with contextlib.suppress(OSError):
            os.close(w.rfd)
        with contextlib.suppress(OSError):
            os.kill(w.pid, _SIGKILL)  # no-op if it already exited
        with contextlib.suppress(OSError):
            os.waitpid(w.pid, 0)
        if oversized:
            res = EmuResult("error", error="response_too_large")
        elif killed or not w.buf:
            res = EmuResult("timeout" if killed else "error",
                            error="worker_deadline" if killed else "worker_died")
        else:
            data = bytes(w.buf)
            self._send_raw(w.conn, data if data.endswith(b"\n") else data + b"\n")
            return
        self._reply(w.conn, res)

    # ----------------------------------------------------------------- deadlines
    def _expire(self, now: float) -> None:
        for c in list(self.readers):
            if now > c.deadline:
                self._close(c)
        while self.queue and now > self.queue[0].deadline:
            self._reply(self.queue.popleft(), EmuResult("busy", error="queue_timeout"))
        for c in list(self.writers):
            if now > c.deadline:
                self._close(c)
        if self.active is not None and now - self.active.started > WORKER_DEADLINE:
            self._finish_worker(killed=True)

    # ----------------------------------------------------------------- replies
    def _reply(self, c: _Conn, res: EmuResult) -> None:
        self._send_raw(c, _encode(res))

    def _send_raw(self, c: _Conn, data: bytes) -> None:
        if c.closed:
            return
        self._stop_reading(c)
        c.state = _WRITING
        c.out = data
        c.deadline = time.monotonic() + WRITE_TIMEOUT
        self._flush(c)

    def _flush(self, c: _Conn) -> None:
        try:
            sent = c.sock.send(c.out)
        except (BlockingIOError, InterruptedError):
            sent = 0
        except OSError:
            self._close(c)
            return
        c.out = c.out[sent:]
        if not c.out:
            self._close(c)
        elif c not in self.writers:
            self.writers.add(c)
            self.sel.register(c.sock, selectors.EVENT_WRITE, c)

    def _on_writable(self, c: _Conn) -> None:
        self._flush(c)

    def _close(self, c: _Conn) -> None:
        if c.closed:
            return
        c.closed = True
        self.readers.discard(c)
        self.writers.discard(c)
        with contextlib.suppress(ValueError):
            self.queue.remove(c)
        with contextlib.suppress(KeyError, ValueError, OSError):
            self.sel.unregister(c.sock)
        with contextlib.suppress(OSError):
            c.sock.close()


# --------------------------------------------------------------------------- entry
def _bind(sock_path: Path) -> socket.socket:
    sock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    try:
        if stat.S_ISSOCK(sock_path.lstat().st_mode):
            sock_path.unlink()
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o117)  # socket is created 0660, never wider
    try:
        srv.bind(str(sock_path))
    finally:
        os.umask(old)
    srv.listen(16)
    return srv


def main() -> None:
    parser = argparse.ArgumentParser(description="Hardened Unicorn ELF emulator daemon")
    parser.add_argument("--socket", default=DEFAULT_SOCKET_PATH)
    args = parser.parse_args()
    if not hasattr(socket, "AF_UNIX"):
        sys.exit("elf_emu_daemon: AF_UNIX sockets are unavailable on this platform")

    nproc_zero = _probe_nproc_zero()
    _log(f"fork-per-job={HAVE_FORK} rlimit_nproc_zero={nproc_zero}")

    sock_path = Path(args.socket)
    srv = _bind(sock_path)
    sup = Supervisor(srv, nproc_zero=nproc_zero)

    def _sig(_signum: int, _frame: Any) -> None:
        sup.stop = True

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)
    try:
        sup.run()
    finally:
        srv.close()
        with contextlib.suppress(OSError):
            sock_path.unlink()


if __name__ == "__main__":
    main()
