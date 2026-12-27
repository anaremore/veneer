"""Synthetic host filesystem views (persona.sqlite / fs.pickle, honeyfs, overlay and /tmp emulation)."""

from __future__ import annotations

import datetime
import io
import pickle
import posixpath
import re
import sqlite3
import stat
import threading
import time
from pathlib import Path
from typing import Any

from veneer.runtime.vfs_sqlite import SQLiteVFS, VFSNode

from . import state
from .limits import (
    _DOCKER_PROPAGATIONS,
    _KNOWN_HOST_BINS,
    _MONTH_ABBR,
    _NVIDIA_SMI_FAKE_SIZE,
    _SYNTH_TMP_PREFIXES,
    _VIRTUAL_DIRS,
)
from .persona import _boot_id, _gpu_count, _gpu_cuda, _gpu_driver, _gpu_short, _hw, _uptime_seconds
from .shell_parse import _match_host_path

_FALLBACK_HOST_ROOT: list[Any] = [
    "/",
    1,
    0,
    0,
    4096,
    0o40755,
    1718150400,
    [
        ["bin", 0, 0, 0, 7, 0o120777, 1718150400, [], "usr/bin"],
        ["boot", 1, 0, 0, 4096, 0o40755, 1706476800, []],
        ["dev", 1, 0, 0, 4560, 0o40755, 1734309900, []],
        ["etc", 1, 0, 0, 4096, 0o40755, 1734309900, []],
        ["home", 1, 0, 0, 4096, 0o40755, 1706476800, []],
        ["lib", 0, 0, 0, 7, 0o120777, 1718150400, [], "usr/lib"],
        ["lib64", 0, 0, 0, 9, 0o120777, 1718150400, [], "usr/lib64"],
        ["media", 1, 0, 0, 4096, 0o40755, 1718150400, []],
        ["mnt", 1, 0, 0, 4096, 0o40755, 1718150400, []],
        ["opt", 1, 0, 0, 4096, 0o40755, 1718150400, []],
        ["proc", 1, 0, 0, 0, 0o40555, 1734309900, []],
        ["root", 1, 0, 0, 4096, 0o40700, 1718150400, []],
        ["run", 1, 0, 0, 4096, 0o40755, 1734309900, []],
        ["sbin", 0, 0, 0, 8, 0o120777, 1718150400, [], "usr/sbin"],
        ["srv", 1, 0, 0, 4096, 0o40755, 1718150400, []],
        ["sys", 1, 0, 0, 0, 0o40555, 1734309900, []],
        ["tmp", 1, 0, 0, 4096, 0o41777, 1734309900, []],
        ["usr", 1, 0, 0, 4096, 0o40755, 1718150400, []],
        ["var", 1, 0, 0, 4096, 0o40755, 1718150400, []],
    ],
]


class _RestrictedUnpickler(pickle.Unpickler):
    def find_class(self, module: str, name: str) -> Any:
        raise pickle.UnpicklingError(module)


_DB_OPEN_LOCK = threading.Lock()


class _DBNode(list):  # type: ignore[type-arg]
    """An fs.pickle-shaped node materialised on demand from ``persona.sqlite``.

    Directories carry their direct children (one level only); ``nlink`` holds the real
    link count, since grandchildren are never loaded.
    """

    nlink: int | None = None


def _host_fs_db() -> SQLiteVFS | None:
    """The compiled ``persona.sqlite`` (opened once, read-only), or ``None`` if unavailable."""
    db = state._HOST_FS_DB
    if db is not None:
        return db  # type: ignore[no-any-return]
    path = state._HOST_FS_SQLITE
    if path is None:
        return None
    with _DB_OPEN_LOCK:
        if state._HOST_FS_DB is None:
            try:
                state._HOST_FS_DB = SQLiteVFS(path)
            except (OSError, ValueError, sqlite3.Error):
                return None
        return state._HOST_FS_DB  # type: ignore[no-any-return]


def _db_row(n: VFSNode, children: list[Any] | None = None) -> _DBNode:
    return _DBNode([n.name, n.type, n.uid, n.gid, n.size, n.mode, n.ctime, children or [], n.target])


def _db_node(db: SQLiteVFS, path: str) -> _DBNode | None:
    """Node at ``path`` (no symlink following, like the pickle walk) with its children."""
    try:
        node = db.get_node(path)
        if node is None:
            return None
        if not node.is_dir:
            return _db_row(node)
        kids = db.listdir(node.path)
        counts = db.subdir_counts([k.path for k in kids if k.is_dir])
    except sqlite3.Error:
        return None
    children = []
    for k in kids:
        child = _db_row(k)
        if k.is_dir:
            child.nlink = 2 + counts.get(k.path, 0)
        children.append(child)
    out = _db_row(node, children)
    out.nlink = 2 + sum(1 for k in kids if k.is_dir)
    return out


def _load_host_fs_root() -> list[Any]:
    """The host filesystem root: compiled persona.sqlite when configured, else fs.pickle.

    fs.pickle is read with a restricted unpickler (no classes at all) and cached.
    """
    db = _host_fs_db()
    if db is not None:
        root = _db_node(db, "/")
        if root is not None:
            return root
    if state._HOST_FS_LOADED and state._HOST_FS_CACHE is not None:
        return state._HOST_FS_CACHE
    pickle_path = state._HOST_FS_PICKLE
    loaded: list[Any] | None = None
    try:
        if pickle_path.is_file() and pickle_path.stat().st_size <= state._FS_PICKLE_MAX_BYTES:
            with pickle_path.open("rb") as f:
                raw = f.read(state._FS_PICKLE_MAX_BYTES + 1)
            if len(raw) <= state._FS_PICKLE_MAX_BYTES:
                obj = _RestrictedUnpickler(io.BytesIO(raw)).load()
                if isinstance(obj, list) and len(obj) >= 8 and isinstance(obj[7], list):
                    loaded = obj
    except (OSError, pickle.UnpicklingError, EOFError, ValueError, TypeError):
        loaded = None
    state._HOST_FS_CACHE = loaded if loaded is not None else _FALLBACK_HOST_ROOT
    state._HOST_FS_LOADED = True
    return state._HOST_FS_CACHE


def _resolve_fs_node(root: list[Any], rel_path: str) -> list[Any] | None:
    clean = rel_path.strip("/")
    if not clean:
        return root
    if isinstance(root, _DBNode):
        db = _host_fs_db()
        return _db_node(db, "/" + clean) if db is not None else None
    cur = root
    for part in clean.split("/"):
        if not isinstance(cur, list) or len(cur) < 8 or not isinstance(cur[7], list):
            return None
        nxt = None
        for child in cur[7]:
            if isinstance(child, list) and child and str(child[0]) == part:
                nxt = child
                break
        if nxt is None:
            return None
        cur = nxt
    return cur


def _read_honeyfs_etc_file(rel_name: str) -> str | None:
    """Read honeyfs/etc/<rel_name> safely (read-only, size-capped, no traversal)."""
    return _read_honeyfs_file(rel_name, subdir="etc")


def _read_honeyfs_file(rel_name: str, subdir: str = "") -> str | None:
    """Read honeyfs/<subdir>/<rel_name> safely (read-only, size-capped, no traversal)."""
    clean = rel_name.lstrip("/")
    if not clean or ".." in Path(clean).parts:
        return None
    db = _host_fs_db()
    if db is not None:
        try:
            data = db.read_file(posixpath.join("/", subdir, clean), state._HONEYFS_FILE_MAX_BYTES)
        except sqlite3.Error:
            data = None
        if data is not None:
            return data.decode("utf-8", errors="replace")
    try:
        base_dir = (state._HONEYFS_ROOT / subdir).resolve()
        target = (base_dir / clean).resolve()
        if not target.is_relative_to(base_dir) or not target.is_file():
            return None
        with target.open("rb") as f:
            raw = f.read(state._HONEYFS_FILE_MAX_BYTES)
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def _binds_to_mounts(binds: list[str] | None) -> list[dict[str, Any]]:
    mounts: list[dict[str, Any]] = []
    for item in binds or []:
        if not isinstance(item, str) or ":" not in item:
            continue
        parts = item.split(":")
        if len(parts) < 2:
            continue
        src = parts[0]
        dst = parts[1]
        mode = parts[2] if len(parts) >= 3 else ""
        opts = [o.strip() for o in mode.split(",") if o.strip()]
        rw = "ro" not in opts
        prop = next((o for o in opts if o in _DOCKER_PROPAGATIONS), "rslave" if src == "/" else "rprivate")
        mounts.append(
            {
                "Type": "bind",
                "Source": src,
                "Destination": dst,
                "Mode": mode,
                "RW": rw,
                "Propagation": prop,
            }
        )
    return mounts


def _is_busybox_image(image_ref: str) -> bool:
    if not image_ref:
        return False
    base = image_ref.strip().lower().split("@", 1)[0].rsplit("/", 1)[-1].split(":", 1)[0]
    return "alpine" in base or "busybox" in base


def _docker_container_context(rec: dict[str, Any] | None) -> dict[str, Any]:
    if rec is None:
        return {
            "is_busybox": False,
            "host_mounts": ("/host",),
            "privileged": False,
            "pid_mode": "",
            "main_cmd": [],
            "container_pid": 0,
            "env": [],
            "working_dir": "/",
            "in_host_root": False,
            "hostname": state._PROFILE["hostname"],
            "created_ts": time.time(),
            "started_ts": time.time(),
        }
    cfg = rec.get("Config") or {}
    hc = rec.get("HostConfig") or {}
    st = rec.get("State") or {}
    img_name = str(cfg.get("Image") or "")
    mounts = rec.get("Mounts") if isinstance(rec.get("Mounts"), list) else _binds_to_mounts(hc.get("Binds"))
    host_mounts: list[str] = []
    for m in mounts:
        if isinstance(m, dict) and str(m.get("Source") or "") == "/":
            dst = posixpath.normpath(str(m.get("Destination") or ""))
            if dst and dst not in host_mounts:
                host_mounts.append(dst)
    main_cmd: list[str] = []
    ep = cfg.get("Entrypoint")
    if isinstance(ep, list):
        main_cmd.extend(str(x) for x in ep)
    elif isinstance(ep, str) and ep:
        main_cmd.append(ep)
    c_cmd = cfg.get("Cmd")
    if isinstance(c_cmd, list):
        main_cmd.extend(str(x) for x in c_cmd)
    elif isinstance(c_cmd, str) and c_cmd:
        main_cmd.append(c_cmd)
    # A bridge-networked container's UTS hostname is its short ID, not the host's name.
    host_uts = "host" in (str(hc.get("NetworkMode") or "").lower(), str(hc.get("UTSMode") or "").lower())
    hostname = str(cfg.get("Hostname") or "")
    if not hostname:
        hostname = state._PROFILE["hostname"] if host_uts or not rec.get("Id") else str(rec.get("Id"))[:12]
    created_ts = float(rec.get("_created_ts") or time.time())
    return {
        "is_busybox": _is_busybox_image(img_name),
        "host_mounts": tuple(host_mounts),
        "privileged": bool(hc.get("Privileged", False)),
        "pid_mode": str(hc.get("PidMode") or "").lower(),
        "main_cmd": main_cmd,
        "container_pid": int(st.get("Pid") or 0),
        "env": list(cfg.get("Env") or []),
        "working_dir": str(cfg.get("WorkingDir") or "/"),
        "in_host_root": False,
        "hostname": hostname,
        "created_ts": created_ts,
        "started_ts": float(rec.get("_started_ts") or created_ts),
        "container_id": str(rec.get("Id") or ""),
    }


def _uid_name(uid: int) -> str:
    if uid == 0:
        return "root"
    if uid == 1000:
        return str(state._PROFILE["admin_user"])
    return str(uid)


def _format_ls_date(mtime: float, now: float) -> str:
    dt = datetime.datetime.fromtimestamp(mtime, tz=datetime.UTC)
    mon = _MONTH_ABBR[dt.month - 1]
    if abs(now - mtime) > 180 * 86400:
        return f"{mon} {dt.day:2d}  {dt.year:4d}"
    return f"{mon} {dt.day:2d} {dt.hour:02d}:{dt.minute:02d}"


def _node_mode_str(ftype: int, mode: int) -> str:
    if (mode & 0o170000) == 0:
        if ftype == 0:
            mode |= stat.S_IFLNK
        elif ftype == 1:
            mode |= stat.S_IFDIR
        else:
            mode |= stat.S_IFREG
    return stat.filemode(mode)


def _node_nlink(node: list[Any]) -> int:
    explicit = getattr(node, "nlink", None)
    if explicit:
        return int(explicit)
    ftype = int(node[1]) if len(node) > 1 else 2
    if ftype != 1:
        return 1
    children = node[7] if len(node) > 7 and isinstance(node[7], list) else []
    return 2 + sum(1 for c in children if isinstance(c, list) and len(c) > 1 and c[1] == 1)


def _format_ls_node(
    node: list[Any],
    show_all: bool,
    long_fmt: bool,
    is_busybox: bool,
    dotdot: tuple[int, int, float] | None = None,
) -> list[str]:
    """``dotdot`` is ``(mode, nlink, mtime)`` of the parent directory, if known."""
    children = [c for c in (node[7] if len(node) > 7 and isinstance(node[7], list) else []) if isinstance(c, list) and c]
    children.sort(key=lambda c: str(c[0]))
    now = time.time()
    entries: list[tuple[str, str, int, str, str, int, float, str]] = []
    if show_all:
        root_mode = _node_mode_str(1, int(node[5]) if len(node) > 5 else 0o40755)
        root_mtime = float(node[6]) if len(node) > 6 else now
        root_size = int(node[4]) if len(node) > 4 and int(node[4]) > 0 else 4096
        root_user = _uid_name(int(node[2]) if len(node) > 2 else 0)
        root_group = _uid_name(int(node[3]) if len(node) > 3 else 0)
        entries.append((".", root_mode, _node_nlink(node), root_user, root_group, root_size, root_mtime, "."))
        if dotdot is None:
            dotdot = (int(node[5]) if len(node) > 5 else 0o40755, _node_nlink(node), root_mtime)
        entries.append(
            ("..", _node_mode_str(1, dotdot[0]), dotdot[1], "root", "root", 4096, dotdot[2], "..")
        )
    for c in children:
        name = str(c[0])
        if not show_all and name.startswith("."):
            continue
        ftype = int(c[1]) if len(c) > 1 else 2
        uid = int(c[2]) if len(c) > 2 else 0
        gid = int(c[3]) if len(c) > 3 else 0
        size = int(c[4]) if len(c) > 4 else 0
        mode = int(c[5]) if len(c) > 5 else 0o100644
        mtime = float(c[6]) if len(c) > 6 else now
        target = str(c[8]) if ftype == 0 and len(c) > 8 and c[8] else ""
        disp = f"{name} -> {target}" if (long_fmt and target) else name
        entries.append((name, _node_mode_str(ftype, mode), _node_nlink(c), _uid_name(uid), _uid_name(gid), size, mtime, disp))

    if not long_fmt:
        return [e[0] for e in entries]

    total_blocks = 0
    for _name, perms, _nlink, _user, _group, size, _mtime, _disp in entries:
        if perms.startswith("l") or size <= 0:
            continue
        total_blocks += ((size + 4095) // 4096) * 4

    out = [f"total {total_blocks}"]
    if is_busybox:
        for _name, perms, nlink, user, group, size, mtime, disp in entries:
            dstr = _format_ls_date(mtime, now)
            out.append(f"{perms} {nlink:4d} {user:<8s} {group:<8s} {size:9d} {dstr} {disp}")
    else:
        nlink_w = max((len(str(e[2])) for e in entries), default=1)
        user_w = max((len(e[3]) for e in entries), default=1)
        group_w = max((len(e[4]) for e in entries), default=1)
        size_w = max((len(str(e[5])) for e in entries), default=1)
        for _name, perms, nlink, user, group, size, mtime, disp in entries:
            dstr = _format_ls_date(mtime, now)
            # GNU ls leaves two spaces after the mode string (an empty ACL-indicator column).
            out.append(
                f"{perms}  {nlink:{nlink_w}d} {user:<{user_w}s} {group:<{group_w}s} {size:{size_w}d} {dstr} {disp}"
            )
    return out


def _nvidia_smi_head() -> bytes:
    """First bytes of the fake nvidia-smi ELF."""
    return (
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + b"\x03\x00>\x00\x01\x00\x00\x00NVIDIA-SMI "
        + _gpu_driver().encode() + b"\x00libnvidia-ml.so.1\x00"
    )


def _synth_resolve_overlay_path(path: str, ctx: dict[str, Any] | None = None) -> str:
    norm = posixpath.normpath(path)
    if ctx is not None:
        host_rel = _match_host_path(norm, ctx)
        if host_rel is not None:
            return host_rel
    return norm


def _synth_read_known_file(path: str, ctx: dict[str, Any] | None = None) -> bytes | None:
    """Read a synthetic file from the in-memory overlay, honeyfs, or known virtual paths."""
    norm = posixpath.normpath(path)
    ov_path = _synth_resolve_overlay_path(norm, ctx)
    stored = _synth_tmp_get(ov_path, scope=_overlay_scope(norm, ctx))
    if stored is not None:
        return stored
    low = ov_path.lower()
    if low == "/usr/bin/nvidia-smi":
        return _nvidia_smi_head()
    if low == "/proc/driver/nvidia/version":
        return f"NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  {_gpu_driver()}  Release Build\nGCC version:  gcc version 12.3.0 (Ubuntu 12.3.0-1ubuntu1~22.04)\n".encode()
    if low == "/proc/uptime":
        # Monotonic since the compiled boot offset: never wraps (no "% 86400" day cycle).
        up = _uptime_seconds()
        idle = up * max(1, int(_hw("cpu_count"))) * 0.92
        return f"{up:.2f} {idle:.2f}\n".encode()
    if low == "/proc/version":
        return (
            f"Linux version {_hw('kernel')} (buildd@lcy02-amd64-045) "
            f"(gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) {_hw('kernel_build')}\n"
        ).encode()
    if low == "/proc/sys/kernel/random/boot_id":
        return (_boot_id() + "\n").encode("utf-8")
    if low == "/proc/meminfo":
        meminfo = _read_honeyfs_file("proc/meminfo")
        if meminfo is not None:
            return meminfo.encode("utf-8")
    if low == "/etc/hostname":
        return (state._PROFILE["hostname"] + "\n").encode("utf-8")
    if ov_path.startswith("/etc/"):
        content = _read_honeyfs_etc_file(ov_path[len("/etc/") :])
        if content is not None:
            return content.encode("utf-8")
    if low == "/root/.bashrc":
        return b"# ~/.bashrc: executed by bash(1) for non-login shells.\nexport PATH=/usr/local/cuda/bin:$PATH\n"
    if low == "/root/readme-dgx-maintenance.txt":
        return f"{_gpu_short()} Cluster Node Maintenance Notes\nDriver: {_gpu_driver()} | CUDA: {_gpu_cuda()} | vLLM serving active on GPUs 0-{max(0, _gpu_count() // 2 - 1)}\n".encode()
    return None


def _align_ls_long(lines: list[str], first_new: int = 0) -> list[str]:
    """Pad rows ``lines[first_new:]`` into the column layout of the rows before them.

    Existing rows (GNU or BusyBox style) are never rewritten. With no earlier long row to
    copy, the new rows are aligned among themselves like GNU ``ls -l``.
    """
    def _is_long(ln: str) -> bool:
        parts = ln.split(None, 8)
        return len(parts) == 9 and len(parts[0]) == 10

    ref = next((ln for ln in lines[:first_new] if _is_long(ln)), None)
    out = list(lines)
    new_idx = [i for i in range(first_new, len(lines)) if _is_long(lines[i])]
    if ref is not None:
        spans = [m.span() for m in re.finditer(r"\S+", ref)][:6]
        for i in new_idx:
            f = lines[i].split(None, 8)
            row = f[0]
            for k in (1, 2, 3, 4):
                start, end = spans[k]
                col = end - len(f[k]) if k in (1, 4) else start  # numbers right, names left
                row += " " * max(1, col - len(row)) + f[k]
            out[i] = row + " " + f"{f[5]} {f[6].rjust(2)} {f[7].rjust(5)} {f[8]}"
        return out
    if len(new_idx) < 2:
        return out
    rows = {i: lines[i].split(None, 8) for i in new_idx}
    w = [max(len(r[c]) for r in rows.values()) for c in range(1, 5)]
    for i, r in rows.items():
        out[i] = (
            f"{r[0]} {r[1].rjust(w[0])} {r[2].ljust(w[1])} {r[3].ljust(w[2])} {r[4].rjust(w[3])} "
            f"{r[5]} {r[6].rjust(2)} {r[7].rjust(5)} {r[8]}"
        )
    return out


def _synth_ls_path(
    target: str,
    *,
    show_all: bool,
    long_fmt: bool,
    is_busybox: bool,
    ctx: dict[str, Any] | None = None,
    scope: str | None = None,
) -> tuple[list[str], int]:
    """List a directory or file from overlay + persona fs.pickle."""
    ov_path = _synth_resolve_overlay_path(target, ctx)
    if scope is None:
        scope = _overlay_scope(target, ctx)
    # 1. Check overlay file directly
    ov_file = _synth_tmp_get(ov_path, scope=scope)
    now = time.time()
    if ov_file is not None:
        if long_fmt:
            when = _format_ls_date(_synth_tmp_mtime(ov_path, scope=scope) or now, now)
            return [f"-rw-r--r-- 1 root root {len(ov_file)} {when} {target}"], 0
        return [target], 0
    # 2. Check known synthetic files
    if ov_path == "/usr/bin/nvidia-smi":
        if long_fmt:
            return [f"-rwxr-xr-x 1 root root {_NVIDIA_SMI_FAKE_SIZE} Aug 29 13:45 {target}"], 0
        return [target], 0
    # 3. Check fs.pickle directory/file
    root = _load_host_fs_root()
    node = _resolve_fs_node(root, ov_path) if root is not None else None
    ov_children = _synth_tmp_list_dir(ov_path, scope=scope)
    if node is not None and len(node) > 1 and node[1] == 1:
        dotdot: tuple[int, int, float] | None = None
        if posixpath.normpath(ov_path) != "/":
            parent = _resolve_fs_node(root, posixpath.dirname(posixpath.normpath(ov_path)))
            if parent is not None and len(parent) > 6:
                dotdot = (int(parent[5]), _node_nlink(parent), float(parent[6]))
        elif ctx is not None and not ctx.get("in_host_root"):
            dotdot = (0o40755, 1, float(ctx.get("created_ts") or time.time()))
        out = _format_ls_node(
            node,
            show_all=show_all,
            long_fmt=long_fmt,
            is_busybox=is_busybox,
            dotdot=dotdot,
        )
        first_new = len(out)
        for name, is_dir, size in ov_children:
            if not show_all and name.startswith("."):
                continue
            if long_fmt:
                mode = "drwxr-xr-x" if is_dir else "-rw-r--r--"
                when = _format_ls_date(_synth_tmp_mtime(posixpath.join(ov_path, name), scope=scope) or now, now)
                out.append(f"{mode} 1 root root {size} {when} {name}")
            else:
                out.append(name)
        return (_align_ls_long(out, first_new) if long_fmt else out), 0
    if node is not None:
        if long_fmt:
            sz = int(node[4]) if len(node) > 4 else 0
            return [f"-rw-r--r-- 1 root root {sz} Oct 14 10:10 {target}"], 0
        return [target], 0
    virt_mode = _VIRTUAL_DIRS.get(posixpath.normpath(ov_path))
    if ov_children or virt_mode is not None or _synth_tmp_has_dir(ov_path, scope=scope):
        out = []
        if long_fmt:
            out.append(f"total {4 * len(ov_children)}")
            if show_all:
                dmode = _node_mode_str(1, virt_mode or 0o40755)
                boot = _format_ls_date(now - _uptime_seconds(), now)
                out.append(f"{dmode} 2 root root {40 + 20 * len(ov_children)} {boot} .")
                out.append(f"drwxr-xr-x 20 root root 4560 {boot} ..")
        for name, is_dir, size in ov_children:
            if not show_all and name.startswith("."):
                continue
            if long_fmt:
                mode = "drwxr-xr-x" if is_dir else "-rw-r--r--"
                when = _format_ls_date(_synth_tmp_mtime(posixpath.join(ov_path, name), scope=scope) or now, now)
                out.append(f"{mode} 1 root root {size} {when} {name}")
            else:
                out.append(name)
        return (_align_ls_long(out) if long_fmt else out), 0
    return [f"ls: cannot access '{target}': No such file or directory"], 2


def _eval_test_cmd(args: list[str], ctx: dict[str, Any] | None = None) -> int:
    """Evaluate basic ``test`` / ``[ ... ]`` expressions against overlay + fs.pickle."""
    toks = list(args)
    if toks and toks[-1] == "]":
        toks = toks[:-1]
    if not toks:
        return 1
    if len(toks) == 2 and toks[0] in ("-f", "-d", "-e", "-x", "-r", "-s"):
        flag, raw_p = toks[0], toks[1]
        ov_p = _synth_resolve_overlay_path(raw_p, ctx)
        scope = _overlay_scope(raw_p, ctx)
        if flag == "-x":
            base = posixpath.basename(ov_p)
            if ov_p.startswith(("/usr/bin/", "/bin/", "/usr/local/bin/", "/sbin/", "/usr/sbin/")) and base in _KNOWN_HOST_BINS:
                return 0
            return 0 if _synth_tmp_get(ov_p, scope=scope) is not None else 1
        if flag == "-d":
            if (
                _synth_tmp_has_dir(ov_p, scope=scope)
                or ov_p in _VIRTUAL_DIRS
                or ov_p in ("/", "/tmp", "/root", "/etc", "/usr", "/usr/bin", "/dev", "/proc", "/proc/driver/nvidia")
            ):
                return 0
            root = _load_host_fs_root()
            node = _resolve_fs_node(root, ov_p) if root is not None else None
            return 0 if (node is not None and len(node) > 1 and node[1] == 1) else 1
        # -f, -e, -r, -s
        if _synth_read_known_file(raw_p, ctx) is not None:
            return 0
        if flag == "-e" and (_synth_tmp_has_dir(ov_p, scope=scope) or ov_p in ("/dev/nvidia0", "/dev/nvidiactl")):
            return 0
        root = _load_host_fs_root()
        node = _resolve_fs_node(root, ov_p) if root is not None else None
        if node is not None:
            return 0 if (flag == "-e" or len(node) <= 1 or node[1] != 1) else 1
        return 1
    if len(toks) == 3 and toks[1] in ("=", "==", "!="):
        eq = toks[0] == toks[2]
        return 0 if (eq if toks[1] in ("=", "==") else not eq) else 1
    return 1


def _synth_tmp_allowed(path: str) -> str | None:
    if not path or len(path) > 160 or ".." in path:
        return None
    norm = posixpath.normpath(path)
    if norm.startswith(_SYNTH_TMP_PREFIXES):
        return norm
    return None


# Overlay isolation scopes. Host shells (Jupyter, Ray, chroot into a host mount) and
# paths reached through a host bind mount share HOST_SCOPE; everything else written
# inside a container stays private to that container ("ctr:<id>").
HOST_SCOPE = "host"


def _overlay_scope(path: str, ctx: dict[str, Any] | None) -> str:
    """Isolation scope for ``path`` as seen from ``ctx`` (``None`` = a host shell)."""
    if ctx is None or ctx.get("in_host_root"):
        return HOST_SCOPE
    if _match_host_path(posixpath.normpath(path), ctx) is not None:
        return HOST_SCOPE
    cid = str(ctx.get("container_id") or "")
    return f"ctr:{cid}" if cid else "ctr:-"


def _container_scope(container_id: str) -> str:
    return f"ctr:{container_id}" if container_id else "ctr:-"


def _synth_tmp_drop_scope(scope: str) -> None:
    """Forget every overlay entry of ``scope`` (e.g. when its container is removed)."""
    if scope == HOST_SCOPE:
        return
    with state._SYNTH_TMP_LOCK:
        for k in [k for k in state._SYNTH_TMP_FILES if k[0] == scope]:
            state._SYNTH_TMP_FILES.pop(k, None)
        for k in [k for k in state._SYNTH_TMP_DIRS if k[0] == scope]:
            state._SYNTH_TMP_DIRS.pop(k, None)


def _synth_tmp_mkdir(path: str, *, scope: str = HOST_SCOPE) -> None:
    norm = _synth_tmp_allowed(path)
    if norm is None:
        return
    now = time.time()
    with state._SYNTH_TMP_LOCK:
        state._SYNTH_TMP_DIRS[(scope, norm)] = now
        while len(state._SYNTH_TMP_DIRS) > state._SYNTH_TMP_MAX:
            state._SYNTH_TMP_DIRS.pop(next(iter(state._SYNTH_TMP_DIRS)))


def _synth_tmp_has_dir(path: str, *, scope: str = HOST_SCOPE) -> bool:
    norm = posixpath.normpath(path)
    now = time.time()
    with state._SYNTH_TMP_LOCK:
        ts = state._SYNTH_TMP_DIRS.get((scope, norm))
        if ts is not None and now - ts <= state._SYNTH_TMP_TTL:
            return True
        pfx = norm.rstrip("/") + "/"
        for (k_scope, k), (fts, _) in state._SYNTH_TMP_FILES.items():
            if k_scope == scope and now - fts <= state._SYNTH_TMP_TTL and k.startswith(pfx):
                return True
        return False


def _synth_tmp_list_dir(dir_path: str, *, scope: str = HOST_SCOPE) -> list[tuple[str, bool, int]]:
    """Return ``[(name, is_dir, size), ...]`` for overlay entries directly under ``dir_path``."""
    norm = posixpath.normpath(dir_path).rstrip("/") or "/"
    pfx = "/" if norm == "/" else norm + "/"
    now = time.time()
    entries: dict[str, tuple[bool, int]] = {}
    with state._SYNTH_TMP_LOCK:
        for key, (ts, data) in list(state._SYNTH_TMP_FILES.items()):
            if now - ts > state._SYNTH_TMP_TTL:
                state._SYNTH_TMP_FILES.pop(key, None)
                continue
            k_scope, k = key
            if k_scope != scope or not k.startswith(pfx):
                continue
            rest = k[len(pfx) :]
            if "/" in rest:
                sub = rest.split("/", 1)[0]
                entries.setdefault(sub, (True, 4096))
            elif rest:
                entries[rest] = (False, len(data))
        for key, ts in list(state._SYNTH_TMP_DIRS.items()):
            if now - ts > state._SYNTH_TMP_TTL:
                state._SYNTH_TMP_DIRS.pop(key, None)
                continue
            d_scope, d = key
            if d_scope != scope or not d.startswith(pfx):
                continue
            rest = d[len(pfx) :]
            if rest and "/" not in rest:
                entries.setdefault(rest, (True, 4096))
    return [(name, is_dir, sz) for name, (is_dir, sz) in sorted(entries.items())]


def _synth_tmp_put(path: str, data: bytes, *, append: bool = False, scope: str = HOST_SCOPE) -> None:
    norm = _synth_tmp_allowed(path)
    if norm is None:
        return
    now = time.time()
    key = (scope, norm)
    with state._SYNTH_TMP_LOCK:
        expired = [k for k, (ts, _) in state._SYNTH_TMP_FILES.items() if now - ts > state._SYNTH_TMP_TTL]
        for k in expired:
            state._SYNTH_TMP_FILES.pop(k, None)
        if append and key in state._SYNTH_TMP_FILES:
            prev = state._SYNTH_TMP_FILES[key][1]
            data = prev + data
        state._SYNTH_TMP_FILES[key] = (now, data[:4096])
        parent = posixpath.dirname(norm)
        if _synth_tmp_allowed(parent):
            state._SYNTH_TMP_DIRS[(scope, parent)] = now
        while len(state._SYNTH_TMP_FILES) > state._SYNTH_TMP_MAX:
            state._SYNTH_TMP_FILES.pop(next(iter(state._SYNTH_TMP_FILES)))


def _synth_tmp_mtime(path: str, *, scope: str = HOST_SCOPE) -> float | None:
    """When an overlay file or directory was last written, or ``None`` if it is not in the overlay."""
    key = (scope, posixpath.normpath(path))
    with state._SYNTH_TMP_LOCK:
        rec = state._SYNTH_TMP_FILES.get(key)
        if rec is not None:
            return rec[0]
        return state._SYNTH_TMP_DIRS.get(key)


def _synth_tmp_get(path: str, *, scope: str = HOST_SCOPE) -> bytes | None:
    key = (scope, posixpath.normpath(path))
    now = time.time()
    with state._SYNTH_TMP_LOCK:
        rec = state._SYNTH_TMP_FILES.get(key)
        if not rec:
            return None
        ts, data = rec
        if now - ts > state._SYNTH_TMP_TTL:
            state._SYNTH_TMP_FILES.pop(key, None)
            return None
        return data
