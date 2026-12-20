"""Read-only SQLite store for the compiled virtual filesystem (``persona.sqlite``).

``fs.pickle`` can only be read by unpickling it (and only Cowrie trusts that). This module
writes the same tree into one ``WITHOUT ROWID`` table keyed by absolute path, so any surface
can look nodes up lazily with plain SQL: no pickle deserialization, no full-tree load.
Readers open the file with ``mode=ro&immutable=1``; nothing can write through them.
"""

from __future__ import annotations

import os
import posixpath
import sqlite3
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any, NamedTuple

VFS_SCHEMA_VERSION = 1
SQLITE_NAME = "persona.sqlite"

# Node types, identical to the fs.pickle encoding (veneer.vfs.T_*).
T_LINK, T_DIR, T_FILE, T_BLK, T_CHR, T_SOCK, T_FIFO = range(7)
_MAX_LINK_HOPS = 16

_SCHEMA = (
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID",
    "CREATE TABLE nodes ("
    " path TEXT PRIMARY KEY,"
    " parent TEXT NOT NULL,"
    " name TEXT NOT NULL,"
    " type INTEGER NOT NULL,"
    " mode INTEGER NOT NULL,"
    " uid INTEGER NOT NULL,"
    " gid INTEGER NOT NULL,"
    " size INTEGER NOT NULL,"
    " ctime INTEGER NOT NULL,"
    " target TEXT,"
    " data BLOB"
    ") WITHOUT ROWID",
    "CREATE INDEX nodes_by_parent ON nodes (parent, name)",
)
_COLS = "path, name, type, mode, uid, gid, size, ctime, target"


class VFSNode(NamedTuple):
    """Metadata of one virtual filesystem entry (contents are read separately)."""

    path: str
    name: str
    type: int
    mode: int
    uid: int
    gid: int
    size: int
    ctime: int
    target: str | None

    @property
    def is_dir(self) -> bool:
        return self.type == T_DIR

    @property
    def is_link(self) -> bool:
        return self.type == T_LINK


def _iter_tree(tree: list[Any]) -> Iterator[tuple[Any, ...]]:
    """Yield one ``nodes`` row per entry of an fs.pickle-style nested list tree."""
    stack: list[tuple[str, str, list[Any]]] = [("/", "", tree)]
    while stack:
        path, parent, node = stack.pop()
        ftype = int(node[1])
        contents = node[7] if len(node) > 7 else None
        target = node[8] if len(node) > 8 and node[8] else None
        data = bytes(contents) if ftype == T_FILE and isinstance(contents, bytes | bytearray) else None
        name = "/" if path == "/" else posixpath.basename(path)
        yield (
            path,
            parent,
            name,
            ftype,
            int(node[5]),
            int(node[2]),
            int(node[3]),
            int(node[4]),
            int(node[6]),
            str(target) if target is not None else None,
            data,
        )
        if ftype == T_DIR and isinstance(contents, list):
            for child in contents:
                if not isinstance(child, list) or len(child) < 7:
                    continue
                cname = str(child[0])
                if not cname or "/" in cname or cname in (".", ".."):
                    continue
                stack.append((posixpath.join(path, cname), path, child))


def write_vfs_sqlite(tree: list[Any], path: str | os.PathLike[str]) -> int:
    """Write ``tree`` (fs.pickle format) to ``path`` atomically; returns the node count."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    if tmp.exists():
        tmp.unlink()
    conn = sqlite3.connect(str(tmp))
    try:
        conn.execute("PRAGMA page_size = 8192")
        conn.execute("PRAGMA journal_mode = OFF")
        conn.execute("PRAGMA synchronous = OFF")
        for stmt in _SCHEMA:
            conn.execute(stmt)
        count = 0
        with conn:
            for row in _iter_tree(tree):
                conn.execute("INSERT OR REPLACE INTO nodes VALUES (?,?,?,?,?,?,?,?,?,?,?)", row)
                count += 1
            conn.executemany(
                "INSERT INTO meta VALUES (?, ?)",
                [("schema_version", str(VFS_SCHEMA_VERSION)), ("node_count", str(count))],
            )
    finally:
        conn.close()
    os.replace(tmp, out)
    return count


def _norm(path: str) -> str:
    p = posixpath.normpath("/" + str(path).lstrip("/"))
    return "/" if p in ("/", "//") else p


class SQLiteVFS:
    """Lazy, thread-safe, read-only view of a ``persona.sqlite`` file."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        if not self.path.is_file():
            raise FileNotFoundError(str(self.path))
        uri = self.path.resolve().as_uri() + "?mode=ro&immutable=1"
        self._conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
        self._lock = threading.Lock()
        try:
            version = self._one("SELECT value FROM meta WHERE key = 'schema_version'")
        except sqlite3.DatabaseError as exc:
            self._conn.close()
            raise ValueError(f"{self.path} is not a Veneer VFS database: {exc}") from exc
        if version is None or int(version[0]) != VFS_SCHEMA_VERSION:
            self._conn.close()
            raise ValueError(f"{self.path}: unsupported VFS schema {version!r}")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SQLiteVFS:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _one(self, sql: str, args: tuple[Any, ...] = ()) -> tuple[Any, ...] | None:
        with self._lock:
            return self._conn.execute(sql, args).fetchone()

    def _all(self, sql: str, args: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        with self._lock:
            return self._conn.execute(sql, args).fetchall()

    def _lookup(self, path: str) -> VFSNode | None:
        row = self._one(f"SELECT {_COLS} FROM nodes WHERE path = ?", (path,))
        return VFSNode(*row) if row else None

    def resolve(self, path: str, follow_last: bool = True) -> VFSNode | None:
        """Node at ``path``, following symlinks in every component (and the last one if asked)."""
        parts = [p for p in _norm(path).split("/") if p]
        cur = "/"
        hops = 0
        i = 0
        node = self._lookup("/")
        while i < len(parts):
            nxt = posixpath.join(cur, parts[i])
            node = self._lookup(nxt)
            if node is None:
                return None
            last = i == len(parts) - 1
            if node.type == T_LINK and node.target and (follow_last or not last):
                hops += 1
                if hops > _MAX_LINK_HOPS:
                    return None
                target = node.target if node.target.startswith("/") else posixpath.join(cur, node.target)
                rest = parts[i + 1 :]
                parts = [p for p in _norm(target).split("/") if p] + rest
                cur, i = "/", 0
                node = self._lookup("/")
                continue
            if not last and node.type != T_DIR:
                return None
            cur = nxt
            i += 1
        return node

    def get_node(self, path: str, follow: bool = False) -> VFSNode | None:
        """Node stored at exactly ``path`` (``follow=True`` resolves symlinks)."""
        return self.resolve(path) if follow else self._lookup(_norm(path))

    def exists(self, path: str) -> bool:
        return self.resolve(path) is not None

    def isdir(self, path: str) -> bool:
        node = self.resolve(path)
        return node is not None and node.type == T_DIR

    def listdir(self, path: str) -> list[VFSNode]:
        """Children of the directory at ``path`` (sorted by name); ``[]`` if not a directory."""
        node = self.resolve(path)
        if node is None or node.type != T_DIR:
            return []
        rows = self._all(f"SELECT {_COLS} FROM nodes WHERE parent = ? ORDER BY name", (node.path,))
        return [VFSNode(*r) for r in rows]

    def subdir_counts(self, paths: list[str]) -> dict[str, int]:
        """Number of child directories for each directory path (for ``ls -l`` link counts)."""
        if not paths:
            return {}
        marks = ",".join("?" * len(paths))
        rows = self._all(
            f"SELECT parent, COUNT(*) FROM nodes WHERE type = {T_DIR} AND parent IN ({marks}) "
            "GROUP BY parent",
            tuple(paths),
        )
        return {str(p): int(n) for p, n in rows}

    def read_file(self, path: str, max_bytes: int | None = None) -> bytes | None:
        """Embedded contents of the regular file at ``path`` (symlinks followed), or ``None``."""
        node = self.resolve(path)
        if node is None or node.type != T_FILE:
            return None
        if max_bytes is None:
            row = self._one("SELECT data FROM nodes WHERE path = ?", (node.path,))
        else:
            row = self._one(
                "SELECT substr(data, 1, ?) FROM nodes WHERE path = ?", (max(0, int(max_bytes)), node.path)
            )
        if row is None or row[0] is None:
            return None
        data = bytes(row[0])
        if not data and node.size > 0 and max_bytes != 0:
            return None  # metadata-only entry (contents never embedded): not readable
        return data

    def node_count(self) -> int:
        row = self._one("SELECT value FROM meta WHERE key = 'node_count'")
        return int(row[0]) if row else 0
