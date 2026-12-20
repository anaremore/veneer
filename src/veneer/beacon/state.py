"""Single source of truth for mutable beacon state, locks and runtime-patchable limits.

Every other module reads and writes these as ``state.NAME`` (never ``from .state import NAME``),
so patching ``veneer.beacon.state.NAME`` (or the legacy ``scripts/gpu_ai_beacon.py`` shim) takes
effect everywhere.
"""

from __future__ import annotations

import importlib
import os
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any

from .limits import PROFILES

# --- Sensor layout ----------------------------------------------------------
# <root>/src/veneer/beacon/state.py -> <root>. Without a compiled profile the legacy layout
# (<root>/honeyfs, <root>/etc/fs.pickle) is used; persona.load_profile_file() repoints every
# path below at the compiled runtime/ directory the profile lives in.
_SENSOR_ROOT: Path = Path(os.environ.get("VENEER_ROOT") or Path(__file__).resolve().parents[3])
_HONEYFS_ROOT: Path = _SENSOR_ROOT / "honeyfs"
_HOST_FS_PICKLE: Path = _SENSOR_ROOT / "etc" / "fs.pickle"
# Compiled runtime/persona.sqlite (preferred over fs.pickle when set); opened lazily.
_HOST_FS_SQLITE: Path | None = None
_HOST_FS_DB: Any = None
_RUNTIME_DIR: Path | None = None
# Where docker-load uploads are kept (None: <log dir>/docker_captures).
_CAPTURE_DIR: Path | None = None
# Total bytes the capture directory may hold, and the most files it may hold.
_CAPTURE_QUOTA_BYTES = 1024 * 1024 * 1024
_CAPTURE_MAX_FILES = 64

# --- Active persona and event log ---------------------------------------------
_PROFILE: dict[str, Any] = dict(PROFILES["dgx-h100-01"])
_LOG_LOCK = threading.Lock()
_LOG_PATH: Path = Path("data/log/beacon.jsonl")

# --- Ray ----------------------------------------------------------------------
_RAY_JOBS: dict[str, dict[str, Any]] = {}
_RAY_JOB_COUNTER: int = 0
_RAY_JOB_LOCK = threading.RLock()
_RAY_NODE_ID: str = secrets.token_hex(28)

# --- Process start / emulated service uptimes ---------------------------------
# Built-in containers were started a fixed time before this process came up.
_BEACON_START: float = time.time()
_VLLM_STARTED: float = _BEACON_START - (3 * 86400 + 4127)
_DCGM_STARTED: float = _BEACON_START - (12 * 86400 + 9311)

# --- Docker -------------------------------------------------------------------
_DOCKER_CONTAINERS: dict[str, dict[str, Any]] = {}
_DOCKER_IMAGES: dict[str, dict[str, Any]] = {}
_DOCKER_EXECS: dict[str, dict[str, Any]] = {}
_BUILTIN_IMAGE_REFS = frozenset(
    {"nvcr.io/nvidia/vllm:24.09-py3", "nvcr.io/nvidia/k8s/dcgm-exporter:3.3.8"}
)
_DOCKER_PULLED_IMAGES: set[str] = set(_BUILTIN_IMAGE_REFS)
# Guards every _DOCKER_* container above; handlers iterate over snapshots and
# never hold it while talking to a client.
_DOCKER_LOCK = threading.RLock()
_DOCKER_MAX_PULLED = 200
_DOCKER_MAX_UNPACKED_BYTES = 512 * 1024 * 1024

# --- Jupyter ------------------------------------------------------------------
_JUPYTER_LOCK = threading.RLock()
_JUPYTER_TMP_FS: dict[str, dict[str, str]] = {}

# --- Synthetic /tmp overlay -----------------------------------------------------
_SYNTH_TMP_LOCK = threading.Lock()
# Keyed by (isolation scope, path): "host" or "ctr:<container id>" (see hostfs._overlay_scope).
_SYNTH_TMP_FILES: dict[tuple[str, str], tuple[float, bytes]] = {}
_SYNTH_TMP_DIRS: dict[tuple[str, str], float] = {}
_SYNTH_TMP_TTL = 1800.0
_SYNTH_TMP_MAX = 128

# --- Host filesystem cache ------------------------------------------------------
_FS_PICKLE_MAX_BYTES = 16 * 1024 * 1024
_HONEYFS_FILE_MAX_BYTES = 64 * 1024
_HOST_FS_CACHE: list[Any] | None = None
_HOST_FS_LOADED: bool = False

# --- Synthesis / evaluation caps -------------------------------------------------
# Most text one synthesized command, variable or notebook value may hold.
_MAX_SYNTH_BYTES = 64 * 1024
_MAX_SYNTH_SECONDS = 2.0
# Nested chroots that cannot be collapsed (e.g. via `sh -c`) re-parse the rest of
# the command at every level, so both depth and the inner script are bounded.
_CHROOT_MAX_DEPTH = 4
_CHROOT_MAX_SCRIPT = 8192
_MAX_ENV_BYTES = 256 * 1024
_MAX_GREP_LINE = 1024
_MAX_INT_BITS = 65536
_MAX_EVAL_STEPS = 200_000
_MAX_EVAL_SECONDS = 5.0

# --- Upload / request caps --------------------------------------------------------
_UPLOAD_MAX_BYTES = 50 * 1024 * 1024
_UPLOAD_MAX_SECONDS = 120.0
_UPLOAD_SLOT_WAIT = 10.0
# Uploads are buffered in memory, so only a few may run at once.
_UPLOAD_SLOTS = threading.Semaphore(2)
# Unread request bytes worth discarding to keep a connection alive.
_DRAIN_CAP = 256 * 1024

# Names the legacy ``scripts/gpu_ai_beacon.py`` shim forwards to this module.
STATE_NAMES: tuple[str, ...] = (
    "_BEACON_START",
    "_BUILTIN_IMAGE_REFS",
    "_CAPTURE_DIR",
    "_CAPTURE_MAX_FILES",
    "_CAPTURE_QUOTA_BYTES",
    "_CHROOT_MAX_DEPTH",
    "_CHROOT_MAX_SCRIPT",
    "_DCGM_STARTED",
    "_DOCKER_CONTAINERS",
    "_DOCKER_EXECS",
    "_DOCKER_IMAGES",
    "_DOCKER_LOCK",
    "_DOCKER_MAX_PULLED",
    "_DOCKER_MAX_UNPACKED_BYTES",
    "_DOCKER_PULLED_IMAGES",
    "_DRAIN_CAP",
    "_FS_PICKLE_MAX_BYTES",
    "_HONEYFS_FILE_MAX_BYTES",
    "_HONEYFS_ROOT",
    "_HOST_FS_CACHE",
    "_HOST_FS_DB",
    "_HOST_FS_LOADED",
    "_HOST_FS_PICKLE",
    "_HOST_FS_SQLITE",
    "_JUPYTER_LOCK",
    "_JUPYTER_TMP_FS",
    "_LOG_LOCK",
    "_LOG_PATH",
    "_MAX_ENV_BYTES",
    "_MAX_EVAL_SECONDS",
    "_MAX_EVAL_STEPS",
    "_MAX_GREP_LINE",
    "_MAX_INT_BITS",
    "_MAX_SYNTH_BYTES",
    "_MAX_SYNTH_SECONDS",
    "_PROFILE",
    "_RAY_JOBS",
    "_RAY_JOB_COUNTER",
    "_RAY_JOB_LOCK",
    "_RAY_NODE_ID",
    "_RUNTIME_DIR",
    "_SENSOR_ROOT",
    "_SYNTH_TMP_DIRS",
    "_SYNTH_TMP_FILES",
    "_SYNTH_TMP_LOCK",
    "_SYNTH_TMP_MAX",
    "_SYNTH_TMP_TTL",
    "_UPLOAD_MAX_BYTES",
    "_UPLOAD_MAX_SECONDS",
    "_UPLOAD_SLOTS",
    "_UPLOAD_SLOT_WAIT",
    "_VLLM_STARTED",
)


def reset() -> None:
    """Restore every value in this module to its import-time default, in place.

    Each load of the legacy ``scripts/gpu_ai_beacon.py`` used to get private globals; the
    package shares one ``state`` module, so tests call this to start from a pristine beacon.
    Re-executing the module rebinds the names, and every other module reads them as
    ``state.NAME``, so the new objects are picked up everywhere.
    """
    eventlog = sys.modules.get("veneer.beacon.eventlog")
    if eventlog is not None:
        eventlog.close_log()
    db = globals().get("_HOST_FS_DB")
    if db is not None:
        db.close()
    importlib.reload(sys.modules[__name__])
