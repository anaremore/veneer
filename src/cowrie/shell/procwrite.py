"""Writes to /proc that root can make on a real host.

/proc/sys/* tunables take a value and read back what was written (and what
`sysctl` reports), kept in the instance state so they last until a reboot.
/proc/sysrq-trigger obeys the commands that end the machine: 'b' reboots,
'o' powers off, 'c' crashes (which reboots too). Everything else under /proc
stays read-only, as do these for a user who is not root.
"""

from __future__ import annotations

import posixpath
from typing import Any

from cowrie.shell import instance_state

SYSRQ = "/proc/sysrq-trigger"
_MAX_VALUE = 256


def writable(protocol: Any, path: str, uid: int) -> bool:
    if int(uid) != 0:
        return False
    if path == SYSRQ:
        return True
    if not path.startswith("/proc/sys/") or path.endswith("/"):
        return False
    # Only an existing tunable takes a write: the kernel has no create.
    try:
        node = protocol.fs.getfile(path)
    except Exception:
        node = None
    return node is not None or path in getattr(protocol.fs, "generated_files", {}) or key(path) in sysctl_values(protocol)


def key(path: str) -> str:
    return path[len("/proc/sys/"):].replace("/", ".")


def sysctl_values(protocol: Any) -> dict[str, str]:
    return instance_state.of(protocol).setdefault("sysctl", {})


def write(protocol: Any, path: str, data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    if path == SYSRQ:
        cmd = text.strip()[:1]
        if cmd in ("b", "c"):
            from cowrie.commands.shutdown import take_down

            take_down(protocol, poweroff=False, delay=0.2)
        elif cmd == "o":
            from cowrie.commands.shutdown import take_down

            take_down(protocol, poweroff=True, delay=0.2)
        return
    value = text.strip()[:_MAX_VALUE]
    set_value(protocol, key(path), value)
    register(protocol, key(path))


def set_value(protocol: Any, name: str, value: str) -> None:
    values = sysctl_values(protocol)
    if name in values or len(values) < 128:
        values[name] = value


def read_override(protocol: Any, path: str) -> bytes | None:
    """The written value of a tunable, for reads of /proc/sys/<key>."""
    if not path.startswith("/proc/sys/"):
        return None
    values = (instance_state.of(protocol).get("sysctl") or {})
    k = key(posixpath.normpath(path))
    if k in values:
        return (values[k] + "\n").encode()
    return None


def register(protocol: Any, name: str) -> None:
    """Make reads of /proc/sys/<name> return the written value (when the
    tunable exists in the filesystem)."""
    path = "/proc/sys/" + name.replace(".", "/")
    gen = getattr(protocol.fs, "generated_files", None)
    if gen is None:
        return
    prev = gen.get(path)
    if getattr(prev, "_sysctl_override", False):
        return

    def generate() -> bytes:
        over = read_override(protocol, path)
        if over is not None:
            return over
        if prev is not None:
            return prev()
        from cowrie.commands.sys_utils import Command_sysctl

        return (Command_sysctl._DEFAULTS.get(name, "0") + "\n").encode()

    generate._sysctl_override = True  # type: ignore[attr-defined]
    gen[path] = generate


def register_all(protocol: Any) -> None:
    for name in list((instance_state.of(protocol).get("sysctl") or {})):
        register(protocol, name)
