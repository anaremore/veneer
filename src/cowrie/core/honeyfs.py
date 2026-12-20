# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Immutable tuple-backed honeyfs — load persona.sqlite or fs.pickle once
# ABOUTME: into a frozen tuple tree shared across all sessions for ancestor-spine COW.

from __future__ import annotations

import configparser
import contextlib
import functools
import os
import pickle
import sqlite3
import stat
from pathlib import Path
from typing import Any

from cowrie.core.config import CowrieConfig
from cowrie.core.resources import open_data_binary

# Mirror of the entry-tuple field indices defined in cowrie.shell.fs.
# Duplicated here to avoid a circular import (fs imports get_tree from
# this module). Keep in sync.
A_NAME = 0
A_TYPE = 1
A_UID = 2
A_GID = 3
A_SIZE = 4
A_MODE = 5
A_CTIME = 6
A_CONTENTS = 7
A_TARGET = 8
A_REALFILE = 9
T_LINK = 0
T_DIR = 1
T_FILE = 2
T_BLK = 3
T_CHR = 4
T_SOCK = 5
T_FIFO = 6

_SEQ = (list, tuple)

_STR_TYPE_MAP: dict[str, int] = {
    "link": T_LINK,
    "symlink": T_LINK,
    "dir": T_DIR,
    "directory": T_DIR,
    "file": T_FILE,
    "reg": T_FILE,
    "regular": T_FILE,
    "blk": T_BLK,
    "block": T_BLK,
    "chr": T_CHR,
    "char": T_CHR,
    "sock": T_SOCK,
    "socket": T_SOCK,
    "fifo": T_FIFO,
}

# Cap on how many T_LINK hops we follow before declaring a loop.
_MAX_SYMLINK_DEPTH = 16


def freeze_tree(node: list[Any] | tuple[Any, ...]) -> tuple[Any, ...]:
    """Recursively freeze a filesystem node tree into immutable tuples.

    Directory children become tuples of frozen child tuples; file bytes stay
    bytes (already immutable); empty list placeholders on non-directories
    become empty tuples so isinstance(..., bytes) semantics are preserved.
    """
    contents = node[A_CONTENTS]
    if isinstance(contents, _SEQ):
        if node[A_TYPE] == T_DIR:
            frozen_contents: Any = tuple(freeze_tree(c) for c in contents)
        else:
            frozen_contents = ()
    else:
        frozen_contents = contents
    return (
        node[A_NAME],
        node[A_TYPE],
        node[A_UID],
        node[A_GID],
        node[A_SIZE],
        node[A_MODE],
        node[A_CTIME],
        frozen_contents,
        node[A_TARGET],
        node[A_REALFILE],
    )


def _find(
    tree: list[Any] | tuple[Any, ...], virtual_path: str, _depth: int = 0
) -> list[Any] | tuple[Any, ...] | None:
    """Walk the cached tree to find the entry at virtual_path.

    Follows T_LINK entries (both intermediate and terminal) up to a
    fixed depth, treating link targets as absolute paths from the tree
    root. Returns None for missing paths, broken links, or symlink loops.
    """
    if _depth > _MAX_SYMLINK_DEPTH:
        return None

    parts = [p for p in virtual_path.split("/") if p]
    node: list[Any] | tuple[Any, ...] = tree
    for part in parts:
        if node[A_TYPE] == T_LINK:
            resolved = _find(tree, node[A_TARGET], _depth + 1)
            if resolved is None:
                return None
            node = resolved
        children = node[A_CONTENTS]
        if not isinstance(children, _SEQ):
            return None
        match = next((c for c in children if c[A_NAME] == part), None)
        if match is None:
            return None
        node = match

    if node[A_TYPE] == T_LINK:
        return _find(tree, node[A_TARGET], _depth + 1)
    return node


def _parse_entry_type(raw_type: Any) -> int:
    if isinstance(raw_type, int):
        return raw_type
    if isinstance(raw_type, str):
        if raw_type.isdigit():
            return int(raw_type)
        return _STR_TYPE_MAP.get(raw_type.strip().lower(), T_FILE)
    return T_FILE


def _default_mode_for(entry_type: int) -> int:
    if entry_type == T_DIR:
        return stat.S_IFDIR | 0o755
    if entry_type == T_LINK:
        return stat.S_IFLNK | 0o777
    if entry_type == T_BLK:
        return stat.S_IFBLK | 0o660
    if entry_type == T_CHR:
        return stat.S_IFCHR | 0o666
    if entry_type == T_SOCK:
        return stat.S_IFSOCK | 0o755
    if entry_type == T_FIFO:
        return stat.S_IFIFO | 0o644
    return stat.S_IFREG | 0o644


def _load_sqlite_tree(db_path: Path) -> tuple[Any, ...]:
    """Load a persona.sqlite VFS database into a frozen immutable tuple tree.

    Supports standard VFS table layouts (``vfs_nodes``, ``vfs``, ``fs_nodes``,
    ``nodes``, ``files``) with either inline content BLOBs or a content-addressed
    ``blobs`` table keyed by SHA-256.
    """
    try:
        conn = sqlite3.connect(
            db_path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True
        )
    except sqlite3.OperationalError:
        conn = sqlite3.connect(str(db_path))

    with contextlib.closing(conn):
        cur = conn.cursor()
        tables = {
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        table_name = next(
            (t for t in ("vfs_nodes", "vfs", "fs_nodes", "nodes", "files") if t in tables),
            None,
        )
        if table_name is None:
            raise ValueError(f"No VFS table found in {db_path}")

        cols = [
            row[1] for row in cur.execute(f"PRAGMA table_info({table_name})").fetchall()
        ]
        col_set = set(cols)
        if "path" not in col_set:
            raise ValueError(f"VFS table {table_name} in {db_path} has no 'path' column")

        type_col = next((c for c in ("type", "entry_type", "kind") if c in col_set), None)
        content_col = next((c for c in ("content", "contents", "data") if c in col_set), None)
        sha_col = next(
            (c for c in ("content_sha256", "blob_sha256", "sha256") if c in col_set),
            None,
        )

        blobs: dict[str, bytes] = {}
        if sha_col is not None and "blobs" in tables:
            blob_cols = [
                row[1] for row in cur.execute("PRAGMA table_info(blobs)").fetchall()
            ]
            key_col = next((c for c in ("sha256", "hash", "id") if c in blob_cols), None)
            val_col = next((c for c in ("data", "content", "blob") if c in blob_cols), None)
            if key_col and val_col:
                for bkey, bval in cur.execute(f"SELECT {key_col}, {val_col} FROM blobs"):
                    if isinstance(bval, memoryview):
                        bval = bytes(bval)
                    elif isinstance(bval, str):
                        bval = bval.encode("utf-8")
                    if bval is not None:
                        blobs[str(bkey)] = bval

        select_cols = ["path"]
        for c in (type_col, "uid", "gid", "size", "mode", "ctime", content_col, sha_col, "target", "realfile"):
            if c and c in col_set and c not in select_cols:
                select_cols.append(c)

        rows = cur.execute(
            f"SELECT {', '.join(select_cols)} FROM {table_name}"
        ).fetchall()

    col_idx = {name: i for i, name in enumerate(select_cols)}
    # Build mutable tree during loading, then freeze to immutable tuples.
    root: list[Any] = ["/", T_DIR, 0, 0, 4096, stat.S_IFDIR | 0o755, 0.0, [], None, None]
    dir_map: dict[str, list[Any]] = {"/": root}
    child_index: dict[str, dict[str, int]] = {"/": {}}

    def _ensure_dir(dpath: str, ctime: float = 0.0) -> list[Any]:
        existing = dir_map.get(dpath)
        if existing is not None:
            return existing
        parts = [p for p in dpath.split("/") if p]
        curr_path = "/"
        curr = root
        for part in parts:
            next_path = f"/{part}" if curr_path == "/" else f"{curr_path}/{part}"
            nxt = dir_map.get(next_path)
            if nxt is None:
                nxt = [part, T_DIR, 0, 0, 4096, stat.S_IFDIR | 0o755, ctime, [], None, None]
                idx_map = child_index.setdefault(curr_path, {})
                if part in idx_map:
                    curr[A_CONTENTS][idx_map[part]] = nxt
                else:
                    idx_map[part] = len(curr[A_CONTENTS])
                    curr[A_CONTENTS].append(nxt)
                dir_map[next_path] = nxt
                child_index[next_path] = {}
            curr = nxt
            curr_path = next_path
        return curr

    # Sort by path depth so parent directories are created before children.
    sorted_rows = sorted(
        rows, key=lambda r: (str(r[0]).count("/"), str(r[0]))
    )

    for row in sorted_rows:
        raw_path = str(row[0] or "/")
        vpath = "/" + raw_path.strip("/") if raw_path != "/" else "/"
        entry_type = (
            _parse_entry_type(row[col_idx[type_col]])
            if type_col is not None
            else T_FILE
        )
        uid = int(row[col_idx["uid"]] or 0) if "uid" in col_idx else 0
        gid = int(row[col_idx["gid"]] or 0) if "gid" in col_idx else 0
        mode = (
            int(row[col_idx["mode"]])
            if "mode" in col_idx and row[col_idx["mode"]] is not None
            else _default_mode_for(entry_type)
        )
        ctime = float(row[col_idx["ctime"]] or 0.0) if "ctime" in col_idx else 0.0
        target = row[col_idx["target"]] if "target" in col_idx else None
        realfile = row[col_idx["realfile"]] if "realfile" in col_idx else None

        raw_content: Any = None
        if content_col is not None:
            raw_content = row[col_idx[content_col]]
        if raw_content is None and sha_col is not None:
            sha_val = row[col_idx[sha_col]]
            if sha_val is not None:
                raw_content = blobs.get(str(sha_val))

        if isinstance(raw_content, memoryview):
            raw_content = bytes(raw_content)
        elif isinstance(raw_content, str):
            raw_content = raw_content.encode("utf-8")

        if entry_type == T_DIR:
            contents: Any = []
        elif raw_content is not None:
            contents = raw_content
        else:
            contents = []

        if "size" in col_idx and row[col_idx["size"]] is not None:
            size = int(row[col_idx["size"]])
        elif isinstance(contents, bytes):
            size = len(contents)
        else:
            size = 4096 if entry_type == T_DIR else 0

        if vpath == "/":
            root[A_UID] = uid
            root[A_GID] = gid
            root[A_SIZE] = size
            root[A_MODE] = mode
            root[A_CTIME] = ctime
            continue

        parent_path, _, name = vpath.rpartition("/")
        parent_path = parent_path or "/"
        parent = _ensure_dir(parent_path, ctime)
        idx_map = child_index.setdefault(parent_path, {})

        if entry_type == T_DIR and vpath in dir_map:
            existing_dir = dir_map[vpath]
            existing_dir[A_UID] = uid
            existing_dir[A_GID] = gid
            existing_dir[A_SIZE] = size
            existing_dir[A_MODE] = mode
            existing_dir[A_CTIME] = ctime
            continue

        node = [name, entry_type, uid, gid, size, mode, ctime, contents, target, realfile]
        if name in idx_map:
            parent[A_CONTENTS][idx_map[name]] = node
        else:
            idx_map[name] = len(parent[A_CONTENTS])
            parent[A_CONTENTS].append(node)
        if entry_type == T_DIR:
            dir_map[vpath] = node
            child_index.setdefault(vpath, {})

    return freeze_tree(root)


def _resolve_source() -> tuple[str, str]:
    """Determine which VFS backing file to load: ('sqlite' | 'pickle' | 'bundled', path)."""
    env_db = os.environ.get("VENEER_PERSONA_DB", "").strip()
    if env_db and Path(env_db).is_file():
        return ("sqlite", env_db)

    for section in ("shell", "honeypot"):
        try:
            cfg_db = CowrieConfig.get(section, "persona_db", fallback="").strip()
        except configparser.Error:
            cfg_db = ""
        if cfg_db and Path(cfg_db).is_file():
            return ("sqlite", cfg_db)

    try:
        filesystem = CowrieConfig.get("shell", "filesystem")
    except configparser.Error:
        filesystem = ""

    if filesystem:
        fs_path = Path(filesystem)
        if fs_path.suffix.lower() in (".sqlite", ".sqlite3", ".db") and fs_path.is_file():
            return ("sqlite", str(fs_path))
        sibling_db = fs_path.with_name("persona.sqlite")
        if sibling_db.is_file():
            return ("sqlite", str(sibling_db))
        return ("pickle", filesystem)

    # If a Veneer profile is configured without an explicit [shell] filesystem,
    # check for a sibling persona.sqlite next to profile.json.
    prof_path = os.environ.get("VENEER_PROFILE", "").strip()
    if not prof_path:
        try:
            prof_path = CowrieConfig.get("honeypot", "veneer_profile", fallback="").strip()
        except configparser.Error:
            prof_path = ""
    if prof_path:
        sibling_db = Path(prof_path).with_name("persona.sqlite")
        if sibling_db.is_file():
            return ("sqlite", str(sibling_db))

    return ("bundled", "fs.pickle")


@functools.lru_cache(maxsize=8)
def _load_tree_cached(
    kind: str, source_path: str, mtime_ns: int, file_size: int
) -> tuple[Any, ...]:
    """Load and freeze a VFS tree, cached by source path + file stat."""
    if kind == "sqlite":
        return _load_sqlite_tree(Path(source_path))

    def _open():
        if kind == "pickle":
            return open(source_path, "rb")
        return open_data_binary("fs.pickle")

    try:
        with _open() as f:
            tree: list[Any] = pickle.load(f)
    except UnicodeDecodeError:
        with _open() as f:
            tree = pickle.load(f, encoding="utf8")
    return freeze_tree(tree)


def _tree() -> tuple[Any, ...]:
    """Load the immutable base filesystem tree once and cache it.

    Resolution:
      1. If persona.sqlite is configured or present alongside [shell] filesystem,
         load from persona.sqlite.
      2. If [shell] filesystem is set, load that pickle file.
      3. Otherwise, load the bundled fs.pickle from cowrie.data.
    """
    kind, source_path = _resolve_source()
    if kind in ("sqlite", "pickle"):
        try:
            st = os.stat(source_path)
            mtime_ns, file_size = st.st_mtime_ns, st.st_size
        except OSError:
            mtime_ns, file_size = 0, 0
    else:
        mtime_ns, file_size = 0, 0
    return _load_tree_cached(kind, source_path, mtime_ns, file_size)


def clear_tree_cache() -> None:
    """Clear the cached immutable base trees (primarily for tests)."""
    _load_tree_cached.cache_clear()


def get_tree() -> tuple[Any, ...]:
    """Return the shared cached immutable filesystem tree.

    Every node and directory child sequence is a tuple, so accidental
    in-place mutation raises TypeError. HoneyPotFilesystem performs
    ancestor-spine copy-on-write on mutation, so read-only sessions do zero
    copying and mutating sessions copy only the mutated path spine.
    """
    return _tree()


def read_file(virtual_path: str) -> bytes:
    """Extract the embedded bytes for a regular file at virtual_path.

    Raises FileNotFoundError if the path doesn't exist in the tree, isn't a
    regular file, or has no embedded contents (A_CONTENTS not bytes).
    """
    node = _find(_tree(), virtual_path)
    if node is None or node[A_TYPE] != T_FILE:
        raise FileNotFoundError(virtual_path)
    contents = node[A_CONTENTS]
    if not isinstance(contents, bytes):
        raise FileNotFoundError(virtual_path)
    return contents


def read_honeyfs_bytes(relpath: str) -> bytes:
    """Read a honeyfs file with operator-override cascade.

    Resolution:
      1. If [honeypot] contents_path is set and <contents_path>/<relpath>
         is a regular file, return its bytes.
      2. Else, extract embedded bytes from the cached tree via read_file.
      3. If neither produces bytes, FileNotFoundError propagates.
    """
    try:
        contents_path = CowrieConfig.get("honeypot", "contents_path")
    except configparser.Error:
        contents_path = ""

    if contents_path:
        operator_path = Path(contents_path) / relpath
        if operator_path.is_file():
            return operator_path.read_bytes()

    return read_file("/" + relpath)
