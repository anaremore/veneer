# SPDX-License-Identifier: BSD-3-Clause

"""Instance state that survives a restart.

A shared instance (one per client /24 under ``share_instance_by_ip``) lives
in memory: the attacker's view of the machine -- files they wrote, keys they
appended to authorized_keys, units they installed, passwords they changed --
was lost on every restart of the honeypot, and a returning attacker could
tell. With ``[honeypot] persist_instances = true`` each instance is saved as
a JSON diff against the shared base filesystem, and restored when its
clients next connect.

What is saved, per instance, in ``<state_path>/instances/<hash>.json``:

- Filesystem changes: an ordered list of "put" (a node's metadata) and "del"
  (a base entry removed) operations, found by walking only the mutated spine
  of the copy-on-write tree. File bytes are never inlined: a file backed by
  a stored artifact names it by SHA-256, and in-memory bytes (tar members,
  dd output, crontab text) are written to the download directory by hash,
  so they are kept for analysis too.
- chattr attributes, the swap state, the PID counter, running simulated
  jobs, per-instance password overrides and ``instance_state`` (packages
  apt installed, stopped containers, the last reboot, sysctls).

Only JSON is read back, and every field is checked: a snapshot is attacker
influenced data. Sizes are capped, snapshots expire after
``persist_ttl_days`` and only the newest ``persist_max_instances`` are kept.
A snapshot that cannot be read is ignored, never half applied.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import posixpath
import re
import time
from typing import TYPE_CHECKING, Any

from twisted.logger import Logger

from cowrie.core.config import CowrieConfig
from cowrie.shell import fs as fsmod
from cowrie.shell import instance_state

if TYPE_CHECKING:
    from cowrie.shell.server import CowrieServer

_log = Logger()

FORMAT_VERSION = 1
# Past these a snapshot is not written (the in-memory instance still works).
MAX_ENTRIES = 20000
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
# In-memory file bytes larger than this are saved size-only.
MAX_BLOB_BYTES = 32 * 1024 * 1024
# Pseudo-filesystems are generated per session, never saved.
_SKIP_PREFIXES = ("/proc", "/sys", "/dev")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_FIELDS = ("uid", "gid", "size", "mode", "ctime")


def enabled() -> bool:
    return CowrieConfig.getboolean("honeypot", "persist_instances", fallback=False)


def instances_dir() -> str:
    state = CowrieConfig.get("honeypot", "state_path", fallback="var/lib/cowrie")
    return os.path.join(state, "instances")


def _download_dir() -> str:
    return CowrieConfig.get("honeypot", "download_path", fallback=".")


def snapshot_path(key: str) -> str:
    name = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:32]
    return os.path.join(instances_dir(), f"{name}.json")


# --- saving -----------------------------------------------------------------


def _skip(path: str) -> bool:
    return any(path == p or path.startswith(p + "/") for p in _SKIP_PREFIXES)


def _children(node: fsmod.Node) -> dict[str, fsmod.Node]:
    contents = node[fsmod.A_CONTENTS]
    if node[fsmod.A_TYPE] != fsmod.T_DIR or not isinstance(contents, (list, tuple)):
        return {}
    return {c[fsmod.A_NAME]: c for c in contents}


class _Collector:
    def __init__(self, filesystem: fsmod.HoneyPotFilesystem) -> None:
        self.fs = filesystem
        self.entries: list[dict[str, Any]] = []
        self.too_big = False
        self.blob_bytes = 0

    def add(self, entry: dict[str, Any]) -> None:
        if len(self.entries) >= MAX_ENTRIES:
            self.too_big = True
            return
        self.entries.append(entry)

    def diff(self, base: fsmod.Node | None, cur: fsmod.Node, path: str) -> None:
        if self.too_big or cur is base or _skip(path):
            return
        if base is None or base[fsmod.A_TYPE] != cur[fsmod.A_TYPE]:
            self.put_tree(cur, path, base)
            return
        if self._changed(base, cur):
            self.add(self._entry(cur, path, base))
        if cur[fsmod.A_TYPE] != fsmod.T_DIR:
            return
        before, after = _children(base), _children(cur)
        for name in before:
            if name not in after and not _skip(_join(path, name)):
                self.add({"op": "del", "path": _join(path, name)})
        for name, child in after.items():
            self.diff(before.get(name), child, _join(path, name))

    def put_tree(self, cur: fsmod.Node, path: str, base: fsmod.Node | None) -> None:
        if _skip(path):
            return
        if base is not None:
            # A base entry of another type was replaced: drop it first, so a
            # new directory does not inherit the old one's children.
            self.add({"op": "del", "path": path})
        self.add(self._entry(cur, path, None))
        for name, child in _children(cur).items():
            if self.too_big:
                return
            self.put_tree(child, _join(path, name), None)

    def _changed(self, base: fsmod.Node, cur: fsmod.Node) -> bool:
        if id(cur) in self.fs.file_attrs:
            return True
        for idx in (fsmod.A_UID, fsmod.A_GID, fsmod.A_SIZE, fsmod.A_MODE,
                    fsmod.A_CTIME, fsmod.A_TARGET, fsmod.A_REALFILE):
            if base[idx] != cur[idx]:
                return True
        if cur[fsmod.A_TYPE] == fsmod.T_DIR:
            return False
        a, b = base[fsmod.A_CONTENTS], cur[fsmod.A_CONTENTS]
        return a is not b and a != b

    def _entry(
        self, node: fsmod.Node, path: str, base: fsmod.Node | None
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {"op": "put", "path": path, "type": node[fsmod.A_TYPE]}
        for name, idx in zip(
            _FIELDS,
            (fsmod.A_UID, fsmod.A_GID, fsmod.A_SIZE, fsmod.A_MODE, fsmod.A_CTIME),
        ):
            entry[name] = node[idx]
        if node[fsmod.A_TYPE] == fsmod.T_LINK:
            entry["target"] = node[fsmod.A_TARGET]
        attrs = self.fs.file_attrs.get(id(node))
        if attrs is not None and attrs[1]:
            entry["attrs"] = sorted(attrs[1])
        if node[fsmod.A_TYPE] == fsmod.T_FILE:
            entry.update(self._content(node, base))
        return entry

    def _content(self, node: fsmod.Node, base: fsmod.Node | None) -> dict[str, Any]:
        realfile = node[fsmod.A_REALFILE]
        if realfile:
            sha = _stored_sha(realfile)
            return {"blob": sha} if sha else {}
        contents = node[fsmod.A_CONTENTS]
        if base is not None and contents is base[fsmod.A_CONTENTS]:
            return {"base": True}
        if isinstance(contents, list) and not contents:
            return {"synth": True}
        if isinstance(contents, (bytes, bytearray)) and contents:
            sha = self._store(bytes(contents))
            return {"blob": sha} if sha else {}
        if isinstance(contents, (bytes, bytearray)):
            return {"empty": True}
        return {}

    def _store(self, data: bytes) -> str | None:
        if len(data) > MAX_BLOB_BYTES:
            return None
        sha = hashlib.sha256(data).hexdigest()
        dest = os.path.join(_download_dir(), sha)
        if not os.path.exists(dest):
            try:
                os.makedirs(_download_dir(), exist_ok=True)
                tmp = f"{dest}.persist-{os.getpid()}"
                with open(tmp, "wb") as f:
                    f.write(data)
                os.replace(tmp, dest)
                _log.info(
                    "Stored in-memory file contents with SHA-256 {sha}", sha=sha
                )
            except OSError as e:
                _log.error("Could not store file contents: {error!r}", error=e)
                return None
        return sha


def _join(parent: str, name: str) -> str:
    return "/" + name if parent == "/" else f"{parent}/{name}"


def _stored_sha(realfile: str) -> str | None:
    """The SHA-256 a stored artifact is named by, if ``realfile`` is one."""
    name = os.path.basename(realfile)
    if not _SHA256.fullmatch(name):
        return None
    if os.path.dirname(os.path.abspath(realfile)) != os.path.abspath(_download_dir()):
        return None
    return name


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def snapshot(server: CowrieServer, key: str) -> dict[str, Any] | None:
    """The instance's state as a JSON-able dict, or None if it is too big."""
    from cowrie.core import auth
    from cowrie.core import honeyfs

    entries: list[dict[str, Any]] = []
    filesystem = getattr(server, "fs", None)
    if filesystem is not None:
        collector = _Collector(filesystem)
        collector.diff(honeyfs.get_tree(), filesystem.fs, "/")
        if collector.too_big:
            return None
        entries = collector.entries
    passwords = [
        [_b64(user), _b64(pw)]
        for (k, user), pw in auth._IP_PASSWORDS.items()
        if k == key
    ]
    jobs = []
    for job in getattr(server, "simulated_gpu_jobs", None) or []:
        record = dict(job)
        record["session"] = None
        jobs.append(record)
    return {
        "version": FORMAT_VERSION,
        "key": key,
        "scope": CowrieConfig.get("honeypot", "share_instance_scope", fallback="ip"),
        "saved": time.time(),
        "home": filesystem.home if filesystem is not None else None,
        "swap_kb": list(filesystem.swap_kb)
        if filesystem is not None and filesystem.swap_kb
        else None,
        "last_pid": getattr(server, "last_pid", None),
        "pid_clock": getattr(server, "_pid_clock", 0.0),
        "jobs": jobs,
        "state": dict(getattr(server, "instance_state", None) or {}),
        "passwords": passwords,
        "fs": entries,
    }


def is_dirty(server: CowrieServer, key: str) -> bool:
    from cowrie.core import auth

    filesystem = getattr(server, "fs", None)
    if filesystem is not None and (filesystem._private_fs or filesystem.swap_kb):
        return True
    if getattr(server, "simulated_gpu_jobs", None):
        return True
    if getattr(server, "instance_state", None):
        return True
    return any(k == key for k, _ in auth._IP_PASSWORDS)


def save(server: CowrieServer, key: str) -> bool:
    """Write the instance's snapshot. Returns whether one was written."""
    if not key or not is_dirty(server, key):
        return False
    try:
        state = snapshot(server, key)
        if state is None:
            _log.warn("Instance {key} too large to persist", key=key)
            return False
        text = json.dumps(state, separators=(",", ":"), default=_json_default)
    except (TypeError, ValueError) as e:
        _log.error("Could not serialize instance {key}: {error!r}", key=key, error=e)
        return False
    if len(text) > MAX_SNAPSHOT_BYTES:
        _log.warn("Instance {key} snapshot too large to persist", key=key)
        return False
    path = snapshot_path(key)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.tmp-{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except OSError as e:
        _log.error("Could not save instance {key}: {error!r}", key=key, error=e)
        return False
    return True


def _json_default(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", "replace")
    if isinstance(value, (set, tuple)):
        return list(value)
    raise TypeError(type(value).__name__)


# --- restoring --------------------------------------------------------------


class _Invalid(Exception):
    pass


def _want(value: Any, kind: type | tuple[type, ...]) -> Any:
    if isinstance(value, bool) and kind is not bool:
        raise _Invalid
    if not isinstance(value, kind):
        raise _Invalid
    return value


def _clean_path(value: Any) -> str:
    path = _want(value, str)
    if not path.startswith("/") or "\0" in path or len(path) > 4096:
        raise _Invalid
    norm = posixpath.normpath(path)
    if norm != path or path == "/" or _skip(path):
        raise _Invalid
    return path


def load(key: str) -> dict[str, Any] | None:
    """The validated snapshot for ``key``, or None."""
    path = snapshot_path(key)
    try:
        st = os.stat(path)
    except OSError:
        return None
    ttl = CowrieConfig.getfloat("honeypot", "persist_ttl_days", fallback=30.0)
    if st.st_size > MAX_SNAPSHOT_BYTES or (ttl and time.time() - st.st_mtime > ttl * 86400):
        _remove(path)
        return None
    try:
        with open(path, encoding="utf-8") as f:
            state = json.load(f)
        return _validate(state, key)
    except (OSError, ValueError, _Invalid, TypeError, KeyError):
        _log.warn("Ignoring unreadable instance snapshot {path}", path=path)
        return None


def _validate(state: Any, key: str) -> dict[str, Any]:
    _want(state, dict)
    if state.get("version") != FORMAT_VERSION or state.get("key") != key:
        raise _Invalid
    entries = _want(state.get("fs", []), list)
    if len(entries) > MAX_ENTRIES:
        raise _Invalid
    for entry in entries:
        _want(entry, dict)
        entry["path"] = _clean_path(entry.get("path"))
        if entry.get("op") == "del":
            continue
        if entry.get("op") != "put":
            raise _Invalid
        if _want(entry.get("type"), int) not in range(7):
            raise _Invalid
        for name in ("uid", "gid", "size", "mode"):
            if _want(entry.get(name), int) < 0:
                raise _Invalid
        _want(entry.get("ctime"), (int, float))
        if "target" in entry:
            _want(entry["target"], str)
        if "attrs" in entry:
            attrs = _want(entry["attrs"], list)
            if not all(isinstance(a, str) and len(a) == 1 for a in attrs):
                raise _Invalid
        if "blob" in entry and not _SHA256.fullmatch(_want(entry["blob"], str)):
            raise _Invalid
    for pair in _want(state.get("passwords", []), list):
        if not (isinstance(pair, list) and len(pair) == 2):
            raise _Invalid
        base64.b64decode(_want(pair[0], str), validate=True)
        base64.b64decode(_want(pair[1], str), validate=True)
    for job in _want(state.get("jobs", []), list):
        _want(job, dict)
        _want(job.get("pid"), int)
        _want(job.get("argv"), list)
    if state.get("last_pid") is not None:
        _want(state["last_pid"], int)
    _want(state.get("pid_clock", 0.0), (int, float))
    if state.get("home") is not None:
        _clean_path(state["home"])
    swap = state.get("swap_kb")
    if swap is not None and not (
        isinstance(swap, list) and len(swap) == 2 and all(isinstance(v, int) for v in swap)
    ):
        raise _Invalid
    return state


def restore(server: CowrieServer, key: str, state: dict[str, Any]) -> None:
    """Rebuild ``server`` from a validated snapshot."""
    from cowrie.core import auth

    server.initFileSystem(state.get("home") or "/root")
    filesystem = server.fs
    assert filesystem is not None
    if state.get("swap_kb"):
        filesystem.swap_kb = (state["swap_kb"][0], state["swap_kb"][1])
    applied = 0
    for entry in state["fs"]:
        try:
            if entry["op"] == "del":
                _apply_del(filesystem, entry["path"])
            else:
                _apply_put(filesystem, entry)
            applied += 1
        except (fsmod.FileNotFound, NotADirectoryError, IsADirectoryError, KeyError):
            continue
    if state.get("last_pid") is not None:
        server.last_pid = state["last_pid"]
        server._pid_clock = float(state.get("pid_clock") or time.time())
    server.simulated_gpu_jobs = [dict(job) for job in state.get("jobs", [])][-16:]
    server.instance_state = instance_state.clean(state.get("state"))
    for user, pw in state.get("passwords", []):
        auth.set_ip_password(
            _key_ip(key), base64.b64decode(user), base64.b64decode(pw)
        )
    _log.info(
        "Restored instance {key}: {n} filesystem changes", key=key, n=applied
    )


def _key_ip(key: str) -> str:
    """An address inside the instance key, for APIs keyed by client IP."""
    return key.split("/", 1)[0]


def _parent_children(filesystem: fsmod.HoneyPotFilesystem, path: str) -> list[Any]:
    parent = posixpath.dirname(path) or "/"
    return filesystem._cow_dir_children(parent, follow_symlinks=False)


def _apply_del(filesystem: fsmod.HoneyPotFilesystem, path: str) -> None:
    children = _parent_children(filesystem, path)
    name = posixpath.basename(path)
    children[:] = [c for c in children if c[fsmod.A_NAME] != name]


def _apply_put(filesystem: fsmod.HoneyPotFilesystem, entry: dict[str, Any]) -> None:
    path = entry["path"]
    children = _parent_children(filesystem, path)
    name = posixpath.basename(path)
    pos = next((i for i, c in enumerate(children) if c[fsmod.A_NAME] == name), -1)
    existing = children[pos] if pos >= 0 else None
    kind = entry["type"]
    node: list[Any] = [None] * 10
    node[fsmod.A_NAME] = name
    node[fsmod.A_TYPE] = kind
    node[fsmod.A_UID] = entry["uid"]
    node[fsmod.A_GID] = entry["gid"]
    node[fsmod.A_SIZE] = entry["size"]
    node[fsmod.A_MODE] = entry["mode"]
    node[fsmod.A_CTIME] = entry["ctime"]
    node[fsmod.A_TARGET] = entry.get("target")
    if kind == fsmod.T_DIR:
        if existing is not None and existing[fsmod.A_TYPE] == fsmod.T_DIR:
            node[fsmod.A_CONTENTS] = list(existing[fsmod.A_CONTENTS] or [])
        else:
            node[fsmod.A_CONTENTS] = []
    elif kind == fsmod.T_FILE:
        _restore_content(node, entry, existing)
    if existing is not None:
        filesystem.file_attrs.pop(id(existing), None)
        children[pos] = node
    else:
        children.append(node)
    if entry.get("attrs"):
        filesystem.file_attrs[id(node)] = (node, set(entry["attrs"]))
    filesystem._private_fs = True


def _restore_content(
    node: list[Any], entry: dict[str, Any], existing: fsmod.Node | None
) -> None:
    if "blob" in entry:
        stored = os.path.join(_download_dir(), entry["blob"])
        if os.path.isfile(stored):
            node[fsmod.A_REALFILE] = stored
            node[fsmod.A_SIZE] = os.path.getsize(stored)
            return
    if entry.get("base") and existing is not None and existing[fsmod.A_TYPE] == fsmod.T_FILE:
        node[fsmod.A_CONTENTS] = existing[fsmod.A_CONTENTS]
        node[fsmod.A_REALFILE] = existing[fsmod.A_REALFILE]
        return
    if entry.get("empty"):
        node[fsmod.A_CONTENTS] = b""
        return
    # Content-less: the filesystem synthesizes an ELF image of the size on read.
    node[fsmod.A_CONTENTS] = []


# --- housekeeping -----------------------------------------------------------


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def prune() -> None:
    """Drop expired snapshots and all but the newest ``persist_max_instances``."""
    directory = instances_dir()
    try:
        names = [n for n in os.listdir(directory) if n.endswith(".json")]
    except OSError:
        return
    ttl = CowrieConfig.getfloat("honeypot", "persist_ttl_days", fallback=30.0)
    keep = CowrieConfig.getint("honeypot", "persist_max_instances", fallback=2048)
    now = time.time()
    dated = []
    for name in names:
        path = os.path.join(directory, name)
        try:
            mtime = os.stat(path).st_mtime
        except OSError:
            continue
        if ttl and now - mtime > ttl * 86400:
            _remove(path)
            continue
        dated.append((mtime, path))
    dated.sort(reverse=True)
    for _, path in dated[keep:]:
        _remove(path)
    for name in os.listdir(directory):
        if ".tmp-" in name:
            _remove(os.path.join(directory, name))
