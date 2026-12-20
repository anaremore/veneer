"""Listener table, bounded HTTP server and the beacon entry point."""

from __future__ import annotations

import argparse
import contextlib
import heapq
import json
import os
import signal
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import state
from .http_base import _QuietBaseHandler
from .limits import PROFILES
from .persona import load_profile_file
from .registry import REGISTRY

# Process-wide admission limits shared by EVERY listener (7 listeners x 128 threads would
# blow through systemd's TasksMax=256; one shared budget never can).
MAX_CONNECTIONS = 128
MAX_CONNECTIONS_PER_IP = 16
# A client has this long, from its first byte, to finish sending the request line + headers.
HEADER_TIMEOUT = 10.0
# Handler threads need little stack; 256 KiB keeps 128 of them cheap (POSIX default is 8 MiB).
THREAD_STACK_SIZE = 262144


class BeaconContext:
    """Admission control and header deadlines shared by all of a process's listeners.

    * ``max_connections`` live connections in total (a ``BoundedSemaphore``), across listeners;
    * ``max_per_ip`` live connections per source address;
    * ``header_timeout`` seconds for a request's head once its first byte arrived, enforced by
      one watchdog thread that shuts the socket down (so drip-fed headers cannot pin a slot);
    * ``thread_stack_size`` for handler threads, applied by :meth:`apply_thread_stack_size`.
    """

    _default: BeaconContext | None = None
    _default_lock = threading.Lock()

    def __init__(
        self,
        *,
        max_connections: int = MAX_CONNECTIONS,
        max_per_ip: int = MAX_CONNECTIONS_PER_IP,
        header_timeout: float = HEADER_TIMEOUT,
        thread_stack_size: int = THREAD_STACK_SIZE,
    ) -> None:
        self.max_connections = int(max_connections)
        self.max_per_ip = int(max_per_ip)
        self.header_timeout = float(header_timeout)
        self.thread_stack_size = int(thread_stack_size)
        self._slots = threading.BoundedSemaphore(self.max_connections)
        self._ip_lock = threading.Lock()
        self._ip_active: dict[str, int] = {}
        self._active = 0
        self._watch_cv = threading.Condition()
        self._armed: dict[int, socket.socket] = {}
        self._heap: list[tuple[float, int]] = []
        self._next_token = 0
        self._watchdog: threading.Thread | None = None

    @classmethod
    def default(cls) -> BeaconContext:
        """The process-wide context every listener shares unless given its own."""
        with cls._default_lock:
            if cls._default is None:
                cls._default = cls()
            return cls._default

    # -- admission ---------------------------------------------------------------
    @property
    def active(self) -> int:
        """Connections currently holding a slot."""
        with self._ip_lock:
            return self._active

    def acquire(self, ip: str) -> bool:
        if not self._slots.acquire(blocking=False):
            return False
        with self._ip_lock:
            count = self._ip_active.get(ip, 0)
            if count < self.max_per_ip:
                self._ip_active[ip] = count + 1
                self._active += 1
                return True
        self._slots.release()
        return False

    def release(self, ip: str) -> None:
        with self._ip_lock:
            left = self._ip_active.get(ip, 0) - 1
            if left > 0:
                self._ip_active[ip] = left
            else:
                self._ip_active.pop(ip, None)
            self._active -= 1
        self._slots.release()

    # -- threads -----------------------------------------------------------------
    def apply_thread_stack_size(self) -> bool:
        """Use ``thread_stack_size`` for threads started from now on, where supported."""
        if self.thread_stack_size <= 0:
            return False
        try:
            threading.stack_size(self.thread_stack_size)
        except (ValueError, RuntimeError):  # unsupported platform or size
            return False
        return True

    # -- header deadline watchdog --------------------------------------------------
    def arm_header_deadline(self, sock: socket.socket) -> int:
        """Start ``sock``'s header deadline; returns a token for :meth:`disarm`."""
        with self._watch_cv:
            self._next_token += 1
            token = self._next_token
            self._armed[token] = sock
            heapq.heappush(self._heap, (time.monotonic() + self.header_timeout, token))
            if self._watchdog is None:
                self._watchdog = threading.Thread(target=self._watch, name="beacon-header-deadline", daemon=True)
                self._watchdog.start()
            self._watch_cv.notify()
        return token

    def disarm(self, token: int) -> bool:
        """Stop a deadline; ``False`` if it had already expired (the socket was shut down)."""
        with self._watch_cv:
            return self._armed.pop(token, None) is not None

    def _watch(self) -> None:
        with self._watch_cv:
            while True:
                while self._heap and self._heap[0][1] not in self._armed:
                    heapq.heappop(self._heap)
                if not self._heap:
                    self._watch_cv.wait()
                    continue
                deadline, token = self._heap[0]
                wait = deadline - time.monotonic()
                if wait > 0:
                    self._watch_cv.wait(wait)
                    continue
                heapq.heappop(self._heap)
                sock = self._armed.pop(token, None)
                if sock is not None:
                    with contextlib.suppress(OSError):
                        sock.shutdown(socket.SHUT_RDWR)


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer admitting connections through a (shared) :class:`BeaconContext`.

    Excess sockets are closed straight from the accept loop, without spawning a thread. A
    slot is held from accept until the handler thread finishes (``process_request_thread``).
    Passing ``max_connections``/``max_per_ip`` without a ``context`` gives this listener a
    private budget (tests); otherwise every listener shares ``BeaconContext.default()``.
    """

    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        *,
        max_connections: int | None = None,
        max_per_ip: int | None = None,
        context: BeaconContext | None = None,
    ) -> None:
        if context is None:
            if max_connections is None and max_per_ip is None:
                context = BeaconContext.default()
            else:
                context = BeaconContext(
                    max_connections=MAX_CONNECTIONS if max_connections is None else max_connections,
                    max_per_ip=MAX_CONNECTIONS_PER_IP if max_per_ip is None else max_per_ip,
                )
        self.context = context
        self.max_per_ip = context.max_per_ip
        super().__init__(server_address, handler)

    def _acquire(self, ip: str) -> bool:
        return self.context.acquire(ip)

    def _release(self, ip: str) -> None:
        self.context.release(ip)

    def process_request(self, request: Any, client_address: Any) -> None:
        ip = str(client_address[0])
        if not self._acquire(ip):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:  # thread could not start: give the slot back, re-raise
            self._release(ip)
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(str(client_address[0]))


# Derived from the static registry; kept under its historical name for callers and tests.
_HANDLERS: dict[str, type[_QuietBaseHandler]] = {name: p.handler for name, p in REGISTRY.items()}


def _listener_specs(profile: dict[str, Any]) -> list[tuple[int, type[_QuietBaseHandler], str]]:
    """``(port, handler, label)`` of every service, on the ports the profile assigns.

    A port claimed twice goes to the enabled service.
    """
    services = profile.get("services") or {}
    specs: dict[int, tuple[int, type[_QuietBaseHandler], str]] = {}
    for name in sorted(REGISTRY, key=lambda n: not services.get(n, {}).get("enabled")):
        svc = REGISTRY[name]
        port = int(services.get(name, {}).get("port") or svc.default_port)
        specs.setdefault(port, (port, svc.handler, svc.label))
    return list(specs.values())


def _default_capture_dir(log_path: Path) -> Path:
    """``<data>/beacon/downloads`` for the standard ``<data>/log/beacon.jsonl`` layout."""
    log_dir = log_path.resolve().parent
    if log_dir.name == "log":
        return log_dir.parent / "beacon" / "downloads"
    return log_dir / "docker_captures"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NVIDIA DGX H100 multi-protocol GPU/AI beacon")
    parser.add_argument("--bind", default="0.0.0.0", help="IP address to bind listeners")
    parser.add_argument(
        "--log",
        default="data/log/beacon.jsonl",
        help="Path to JSONL telemetry log",
    )
    parser.add_argument(
        "--profile",
        choices=sorted(PROFILES.keys()),
        default="dgx-h100-01",
        help="Built-in legacy profile name (ignored when --profile-file is set)",
    )
    parser.add_argument(
        "--profile-file",
        default=os.environ.get("VENEER_PROFILE", ""),
        help="Path to compiled Veneer runtime/profile.json (its runtime/ dir supplies the "
        "filesystem, facts.json and persona.sqlite)",
    )
    parser.add_argument(
        "--ports",
        default="",
        help="Optional comma-separated subset of ports to bind (defaults to profile ports)",
    )
    parser.add_argument(
        "--capture-dir",
        default=os.environ.get("VENEER_BEACON_CAPTURE_DIR", ""),
        help="Where docker-load uploads are kept (default: <data>/beacon/downloads)",
    )
    args = parser.parse_args(argv)
    state._LOG_PATH = Path(args.log)
    state._CAPTURE_DIR = Path(args.capture_dir) if args.capture_dir else _default_capture_dir(state._LOG_PATH)
    if args.profile_file:
        try:
            load_profile_file(args.profile_file, strict=True)
            vprof = json.loads(Path(args.profile_file).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            # Fail closed: never serve a persona whose filesystem or facts drifted or are missing.
            print(f"[beacon] FATAL: cannot load --profile-file: {exc}", file=sys.stderr, flush=True)
            return 2
        profile_label = f"veneer:{vprof.get('preset', 'custom')}"
    else:
        state._PROFILE = dict(PROFILES[args.profile])
        profile_label = args.profile
    if args.ports.strip():
        enabled_ports = {int(x.strip()) for x in args.ports.split(",") if x.strip().isdigit()}
    else:
        enabled_ports = set(state._PROFILE["ports"])
    print(f"[beacon] Using profile: {profile_label} (host={state._PROFILE['hostname']}, ports={sorted(enabled_ports)})", flush=True)

    context = BeaconContext.default()
    context.apply_thread_stack_size()
    servers: list[_BoundedThreadingHTTPServer] = []
    specs = _listener_specs(state._PROFILE)
    unknown = enabled_ports - {port for port, _, _ in specs}
    if unknown:
        print(f"[beacon] No service is assigned to port(s) {sorted(unknown)}; not bound", flush=True)
    for port, handler, label in specs:
        if port not in enabled_ports:
            continue
        srv = _BoundedThreadingHTTPServer((args.bind, port), handler, context=context)
        servers.append(srv)
        t = threading.Thread(target=srv.serve_forever, name=label, daemon=True)
        t.start()
        print(f"[beacon] Listening on {args.bind}:{port} ({label})", flush=True)

    stop_event = threading.Event()

    def _handle_sig(_sig: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    while not stop_event.is_set():
        stop_event.wait(1.0)
    for srv in servers:
        srv.shutdown()
    return 0
