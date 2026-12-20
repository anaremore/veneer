#!/usr/bin/env python3
"""Thin CLI entrypoint and backward-compatible shim for the Veneer GPU/AI beacon.

The implementation lives in :mod:`veneer.beacon`. This script keeps the historical
``python scripts/gpu_ai_beacon.py --bind ... --profile-file ...`` invocation working and
re-exports the package's public surface under the old module name.

Mutable globals (``_LOG_PATH``, ``_PROFILE``, ``_DOCKER_CONTAINERS``, the ``_*_MAX_*`` limits, ...)
live in :mod:`veneer.beacon.state`. Reading, assigning or ``unittest.mock.patch``-ing them on this
module reads and writes ``veneer.beacon.state`` directly, so the old ``gpu_ai_beacon._X`` idiom
keeps affecting the running beacon.
"""

from __future__ import annotations

import gc
import os
import pkgutil
import sys
import time  # noqa: F401  re-exported: tests patch ``gpu_ai_beacon.time``
import types
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
_SRC = str(_ROOT / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)
os.environ.setdefault("VENEER_ROOT", str(_ROOT))  # legacy honeyfs/ root when no profile is loaded

import veneer.beacon as _pkg  # noqa: E402
from veneer.beacon import eventlog as _eventlog  # noqa: E402
from veneer.beacon import state  # noqa: E402
from veneer.beacon.server import main  # noqa: E402

_STATE_NAMES = frozenset(state.STATE_NAMES)
_DELETED: set[str] = set()  # state names ``mock.patch`` has "deleted" while restoring


class _ShimModule(types.ModuleType):
    """Module type whose state attributes are live views of ``veneer.beacon.state``."""

    def __getattr__(self, name: str) -> Any:
        if name in _STATE_NAMES and name not in _DELETED:
            return getattr(state, name)
        raise AttributeError(f"module {self.__name__!r} has no attribute {name!r}")

    def __setattr__(self, name: str, value: Any) -> None:
        if name in _STATE_NAMES:
            _DELETED.discard(name)
            if name == "_LOG_PATH":
                _eventlog.close_log()  # release the persistent descriptor on the old file
            setattr(state, name, value)
        else:
            super().__setattr__(name, value)

    def __delattr__(self, name: str) -> None:
        if name in _STATE_NAMES:
            if name == "_LOG_PATH":
                _eventlog.close_log()
            _DELETED.add(name)  # patch.__exit__ deletes, sees it gone, then setattr()s the original
        else:
            super().__delattr__(name)

    def __dir__(self) -> list[str]:
        return sorted({*super().__dir__(), *_STATE_NAMES})


def _own_module() -> types.ModuleType:
    mod = sys.modules.get(__name__)
    if mod is not None and vars(mod) is globals():
        return mod
    # Loaded via importlib.util.module_from_spec() without registering in sys.modules.
    return next(r for r in gc.get_referrers(globals()) if isinstance(r, types.ModuleType) and vars(r) is globals())


def _reexport() -> None:
    for info in pkgutil.walk_packages(_pkg.__path__, f"{_pkg.__name__}."):
        mod = __import__(info.name, fromlist=["_"])
        for key, value in vars(mod).items():
            if not key.startswith("__") and key not in _STATE_NAMES:
                globals().setdefault(key, value)


_reexport()
_own_module().__class__ = _ShimModule

if __name__ == "__main__":
    raise SystemExit(main())
