# SPDX-License-Identifier: BSD-3-Clause

"""Small per-instance facts that commands change and later commands read.

The filesystem carries most of what an attacker changes, but some changes
are not files: a package apt installed (``dpkg -l`` lists it, ``apt``
reports it as already installed), a PPA that was added, a container that
was stopped, the time the machine last rebooted, a sysctl that was set, a
GPU process that was killed. Each lives on the server under one dict,
``server.instance_state``, which ``persist`` saves with the instance, so a
returning attacker finds the machine as they left it.

Values are plain JSON. Everything read back from a snapshot is attacker
influenced, so ``clean`` keeps only the known keys, with bounded sizes.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

# key -> the JSON type its value must have
_SCHEMA: dict[str, type] = {
    "packages": dict,  # name -> {"version": str, "files": [str], "desc": str}
    "ppas": list,  # "ppa:owner/name"
    "containers": dict,  # name -> {"state": "exited"|"running", "since": float, "code": int}
    "boot_time": float,  # when the instance last came up from a reboot
    "down_until": float,  # the instance refuses SSH until then
    "sysctl": dict,  # "kernel.panic" -> "15"
    "killed": list,  # PIDs of base processes killed in this instance
}
MAX_STATE_BYTES = 256 * 1024
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:_/-]{0,127}")


def get(server: Any) -> dict[str, Any]:
    """The server's state dict, created on first use."""
    state = getattr(server, "instance_state", None)
    if not isinstance(state, dict):
        state = {}
        try:
            server.instance_state = state
        except AttributeError:
            pass
    return state


def server_of(protocol: Any) -> Any:
    """The server behind a shell protocol, or None."""
    user = getattr(protocol, "user", None)
    server = getattr(user, "server", None)
    if server is None:
        server = getattr(protocol, "_server", None)
    return server


def of(protocol: Any) -> dict[str, Any]:
    server = server_of(protocol)
    return get(server) if server is not None else {}


def clean(raw: Any) -> dict[str, Any]:
    """Keep the known keys of a snapshot's state, with sane types and sizes."""
    if not isinstance(raw, dict):
        return {}
    try:
        if len(json.dumps(raw)) > MAX_STATE_BYTES:
            return {}
    except (TypeError, ValueError):
        return {}
    out: dict[str, Any] = {}
    for key, kind in _SCHEMA.items():
        value = raw.get(key)
        if kind is float:
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                out[key] = float(value)
            continue
        if not isinstance(value, kind):
            continue
        if key == "packages":
            pkgs = {}
            for name, info in list(value.items())[:512]:
                if not (isinstance(name, str) and _NAME.fullmatch(name) and isinstance(info, dict)):
                    continue
                files = [f for f in info.get("files", []) if isinstance(f, str) and f.startswith("/")][:64]
                pkgs[name] = {
                    "version": str(info.get("version", ""))[:64],
                    "desc": str(info.get("desc", ""))[:120],
                    "files": files,
                }
            out[key] = pkgs
        elif key == "ppas":
            out[key] = [p for p in value if isinstance(p, str) and len(p) < 200][:32]
        elif key == "containers":
            conts = {}
            for name, info in list(value.items())[:64]:
                if isinstance(name, str) and _NAME.fullmatch(name) and isinstance(info, dict):
                    conts[name] = {
                        "state": info.get("state") if info.get("state") in ("running", "removed") else "exited",
                        "user_stopped": bool(info.get("user_stopped")),
                        "since": float(info.get("since", 0) or 0),
                        "code": int(info.get("code", 0) or 0) if str(info.get("code", 0)).lstrip("-").isdigit() else 0,
                    }
            out[key] = conts
        elif key == "sysctl":
            out[key] = {
                k: str(v)[:64]
                for k, v in list(value.items())[:128]
                if isinstance(k, str) and re.fullmatch(r"[a-z0-9_.]{1,96}", k)
            }
        elif key == "killed":
            out[key] = [p for p in value if isinstance(p, int) and not isinstance(p, bool) and 0 < p < 4194304][:256]
    return out


def is_down(server: Any, now: float | None = None) -> bool:
    """Whether the instance is still "rebooting"."""
    state = getattr(server, "instance_state", None)
    if not isinstance(state, dict):
        return False
    return float(state.get("down_until", 0) or 0) > (time.time() if now is None else now)


def boot_override(server: Any) -> float | None:
    state = getattr(server, "instance_state", None)
    if isinstance(state, dict) and isinstance(state.get("boot_time"), (int, float)):
        return float(state["boot_time"])
    return None
