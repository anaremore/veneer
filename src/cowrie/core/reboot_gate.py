# ABOUTME: Lets the SSH transport refuse connections to an instance that is
# ABOUTME: "rebooting" without importing the shell layer that knows about it.

"""The shell's realm registers a predicate here; the transport asks it.

A client whose emulated machine was rebooted (``reboot``, sysrq ``b``) finds
sshd not listening until the instance comes back: the connection is closed
before the banner. The transport sits below the shell, so it cannot import the
realm or instance state; the realm hands this module the check instead.
"""

from __future__ import annotations

from collections.abc import Callable

_check: Callable[[str], bool] | None = None


def register(check: Callable[[str], bool] | None) -> None:
    global _check
    _check = check


def is_rebooting(ip: str) -> bool:
    check = _check
    if check is None or not ip:
        return False
    try:
        return bool(check(ip))
    except Exception:
        return False
