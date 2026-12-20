"""Listener table, bounded HTTP server and the beacon entry point."""

from __future__ import annotations

import argparse
import json
import os
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import state
from .handlers.dcgm import DCGMHandler
from .handlers.docker import DockerAPIHandler
from .handlers.jupyter import JupyterHandler
from .handlers.mcp import MCPHandler
from .handlers.ollama import OllamaHandler
from .handlers.ray import RayHandler
from .handlers.vllm import VLLMHandler
from .http_base import _QuietBaseHandler
from .limits import _LISTENERS, PROFILES
from .persona import load_profile_file

# Every accepted connection costs a thread; both caps bound that cost for hostile peers.
MAX_CONNECTIONS = 128
MAX_CONNECTIONS_PER_IP = 16


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a global and a per-source-IP cap on live connections.

    Excess sockets are closed straight from the accept loop, without spawning a thread. A
    slot is held from accept until the handler thread finishes (``process_request_thread``).
    """

    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        *,
        max_connections: int = MAX_CONNECTIONS,
        max_per_ip: int = MAX_CONNECTIONS_PER_IP,
    ) -> None:
        self.max_per_ip = max_per_ip
        self._slots = threading.BoundedSemaphore(max_connections)
        self._ip_lock = threading.Lock()
        self._ip_active: dict[str, int] = {}
        super().__init__(server_address, handler)

    def _acquire(self, ip: str) -> bool:
        if not self._slots.acquire(blocking=False):
            return False
        with self._ip_lock:
            count = self._ip_active.get(ip, 0)
            if count < self.max_per_ip:
                self._ip_active[ip] = count + 1
                return True
        self._slots.release()
        return False

    def _release(self, ip: str) -> None:
        with self._ip_lock:
            left = self._ip_active.get(ip, 0) - 1
            if left > 0:
                self._ip_active[ip] = left
            else:
                self._ip_active.pop(ip, None)
        self._slots.release()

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


_HANDLERS: dict[str, type[_QuietBaseHandler]] = {
    "dcgm": DCGMHandler,
    "ray": RayHandler,
    "vllm": VLLMHandler,
    "ollama": OllamaHandler,
    "docker": DockerAPIHandler,
    "jupyter": JupyterHandler,
    "mcp": MCPHandler,
}


def _listener_specs(profile: dict[str, Any]) -> list[tuple[int, type[_QuietBaseHandler], str]]:
    """``(port, handler, label)`` of every service, on the ports the profile assigns.

    A port claimed twice goes to the enabled service.
    """
    services = profile.get("services") or {}
    specs: dict[int, tuple[int, type[_QuietBaseHandler], str]] = {}
    for name in sorted(_LISTENERS, key=lambda n: not services.get(n, {}).get("enabled")):
        default_port, label = _LISTENERS[name]
        port = int(services.get(name, {}).get("port") or default_port)
        specs.setdefault(port, (port, _HANDLERS[name], label))
    return list(specs.values())


def main() -> int:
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
        help="Path to compiled Veneer runtime/profile.json",
    )
    parser.add_argument(
        "--ports",
        default="",
        help="Optional comma-separated subset of ports to bind (defaults to profile ports)",
    )
    args = parser.parse_args()
    state._LOG_PATH = Path(args.log)
    if args.profile_file:
        load_profile_file(args.profile_file)
        vprof = json.loads(Path(args.profile_file).read_text(encoding="utf-8"))
        profile_label = f"veneer:{vprof.get('preset', 'custom')}"
    else:
        state._PROFILE = dict(PROFILES[args.profile])
        profile_label = args.profile
    if args.ports.strip():
        enabled_ports = {int(x.strip()) for x in args.ports.split(",") if x.strip().isdigit()}
    else:
        enabled_ports = set(state._PROFILE["ports"])
    print(f"[beacon] Using profile: {profile_label} (host={state._PROFILE['hostname']}, ports={sorted(enabled_ports)})", flush=True)

    servers: list[_BoundedThreadingHTTPServer] = []
    specs = _listener_specs(state._PROFILE)
    unknown = enabled_ports - {port for port, _, _ in specs}
    if unknown:
        print(f"[beacon] No service is assigned to port(s) {sorted(unknown)}; not bound", flush=True)
    for port, handler, label in specs:
        if port not in enabled_ports:
            continue
        srv = _BoundedThreadingHTTPServer((args.bind, port), handler)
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
