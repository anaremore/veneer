"""The host's long-running daemons, looked up in the live process table.

`ps`, `netstat -p`, `lsof`, `systemctl status`, `pidof` and /run/*.pid must name
one PID per daemon. They all read it from here, which reads the same table `ps`
shows (persona-generated, minus whatever root killed in this instance), so a
killed vLLM also stops listening on :8000.
"""

from __future__ import annotations

import posixpath
import zlib
from collections.abc import Callable
from typing import Any


def _argv0(args: str) -> str:
    return args.split(" ", 1)[0]


_MATCH: dict[str, Callable[[str], bool]] = {
    "sshd": lambda a: a.startswith(("sshd: /usr/sbin/sshd", "/usr/sbin/sshd")),
    "dockerd": lambda a: _argv0(a) == "/usr/bin/dockerd",
    "containerd": lambda a: _argv0(a) == "/usr/bin/containerd",
    "nv-hostengine": lambda a: _argv0(a) == "/usr/bin/nv-hostengine",
    "nvidia-persistenced": lambda a: _argv0(a) == "/usr/bin/nvidia-persistenced",
    "nv-fabricmanager": lambda a: _argv0(a) == "/usr/bin/nv-fabricmanager",
    "dcgm-exporter": lambda a: posixpath.basename(_argv0(a)) == "dcgm-exporter",
    "ollama": lambda a: posixpath.basename(_argv0(a)) == "ollama" and " serve" in a,
    "ray-dashboard": lambda a: "ray/dashboard/dashboard.py" in a,
    "jupyter": lambda a: "jupyter-lab" in a or "jupyter-notebook" in a,
    "vllm": lambda a: "vllm.entrypoints" in a,
    "cron": lambda a: _argv0(a) in ("/usr/sbin/cron", "/usr/sbin/crond"),
}

# Listening port -> daemon that owns it.
PORT_OWNERS: dict[int, str] = {
    22: "sshd",
    2375: "dockerd",
    5555: "nv-hostengine",
    8000: "vllm",
    8265: "ray-dashboard",
    8888: "jupyter",
    9400: "dcgm-exporter",
    11434: "ollama",
}


def table(command: Any) -> list[dict[str, Any]]:
    from cowrie.commands.ps import process_table

    try:
        return process_table(command)
    except Exception:
        return []


def find(command: Any, name: str, rows: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """The live process row (pid, user, args, started, ...) of daemon ``name``."""
    match = _MATCH.get(name)
    if match is None:
        return None
    for row in rows if rows is not None else table(command):
        if match(str(row.get("args", ""))):
            return row
    return None


def comm(row: dict[str, Any]) -> str:
    """The kernel's 15-byte comm for a row, as systemd and lsof print it."""
    args = str(row.get("args", ""))
    if args.startswith("sshd:"):
        return "sshd"
    return posixpath.basename(_argv0(args))[:15]


def sensor_seed() -> str:
    from cowrie.core.node_profile import veneer_profile

    try:
        return str(veneer_profile().get("seed") or "")
    except Exception:
        return ""


def inode(seed: str, *parts: object) -> int:
    """A stable per-sensor socket inode (static numbers would match across the fleet)."""
    key = ":".join([seed, *map(str, parts)]).encode()
    return 18000 + zlib.crc32(key) % 52000
