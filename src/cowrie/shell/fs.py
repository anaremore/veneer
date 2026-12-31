# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# Todo, use os.stat_result, which contains the stat 10-tuple instead of the custom object.

from __future__ import annotations

import errno
import hashlib
import os
import posixpath
import stat
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeAlias

from twisted.logger import Logger

from cowrie.core import honeyfs
from cowrie.core.artifact import temp_download_path
from cowrie.core.config import CowrieConfig
from cowrie.core.resources import read_data_bytes
from cowrie.shell import elfsynth

if TYPE_CHECKING:
    from collections.abc import Callable

    from cowrie.core.events import EventLog

(
    A_NAME,
    A_TYPE,
    A_UID,
    A_GID,
    A_SIZE,
    A_MODE,
    A_CTIME,
    A_CONTENTS,
    A_TARGET,
    A_REALFILE,
) = list(range(0, 10))
T_LINK, T_DIR, T_FILE, T_BLK, T_CHR, T_SOCK, T_FIFO = list(range(0, 7))

# A filesystem entry: the positional 10-field sequence indexed by the A_*
# constants above — [name, type, uid, gid, size, mode, ctime, contents, target, realfile].
# Shared base nodes are immutable tuples; mutated spine nodes are mutable lists.
Node: TypeAlias = list[Any] | tuple[Any, ...]
_SEQ = (list, tuple)


SPECIAL_PATHS: list[str] = ["/sys", "/proc", "/dev/pts"]


def is_virtual_fs_path(path: str) -> bool:
    """True for pseudo-filesystems (/dev, /proc, /sys) that allocate no disk blocks."""
    norm = posixpath.normpath(path)
    return norm in ("/dev", "/proc", "/sys") or norm.startswith(
        ("/dev/", "/proc/", "/sys/")
    )


def allocated_blocks_1k(node: Node, path: str) -> int:
    """Return allocated disk space in 1 KiB blocks (st_blocks // 2) for ext4.

    - Pseudo-filesystems (/proc, /sys, /dev): 0
    - Symlinks, devices, sockets, fifos: 0
    - Directories: 4 (one 4 KiB ext4 block)
    - Regular files: ceil(size / 4096) * 4 (0 for empty files)
    """
    if is_virtual_fs_path(path) or node[A_TYPE] not in (T_FILE, T_DIR):
        return 0
    if node[A_TYPE] == T_DIR:
        return 4
    size = int(node[A_SIZE])
    if size <= 0:
        return 0
    return ((size + 4095) // 4096) * 4


def _safetensors_head(path: str, size: int) -> bytes:
    """The first bytes of a weight shard listed without contents: the
    safetensors header (an 8-byte little-endian length, then JSON naming
    bf16 tensors), then tensor data. Only a bounded prefix is produced; the
    listed size stays what ls, du and stat report."""
    import hashlib
    import json
    import struct

    seed = hashlib.sha256(path.encode()).digest()
    layer = seed[0] % 80
    hidden, inter = 8192, 28672
    tensors: dict[str, object] = {"__metadata__": {"format": "pt"}}
    offset = 0
    for part, shape in (
        ("mlp.down_proj.weight", [hidden, inter]),
        ("mlp.gate_proj.weight", [inter, hidden]),
        ("mlp.up_proj.weight", [inter, hidden]),
        ("self_attn.k_proj.weight", [1024, hidden]),
        ("self_attn.o_proj.weight", [hidden, hidden]),
        ("self_attn.q_proj.weight", [hidden, hidden]),
        ("self_attn.v_proj.weight", [1024, hidden]),
    ):
        n = shape[0] * shape[1] * 2
        tensors[f"model.layers.{layer}.{part}"] = {"dtype": "BF16", "shape": shape, "data_offsets": [offset, offset + n]}
        offset += n
    header = json.dumps(tensors, separators=(",", ":")).encode()
    header += b" " * (-len(header) % 8)
    head = struct.pack("<Q", len(header)) + header
    body = hashlib.shake_256(seed).digest(min(max(size - len(head), 0), 1 << 16))
    return (head + body)[: max(size, 0)]


def format_human_size(size_bytes: int, *, si: bool = False) -> str:
    """Format a byte count matching GNU coreutils 8.32 human_readable (-h / --si)."""
    if size_bytes <= 0:
        return "0"
    base = 1000 if si else 1024
    if size_bytes < base:
        return str(size_bytes)
    suffixes = (
        ("", "k", "M", "G", "T", "P", "E", "Z", "Y")
        if si
        else ("", "K", "M", "G", "T", "P", "E", "Z", "Y")
    )
    unit_idx = 0
    unit_val = 1
    while unit_idx + 1 < len(suffixes) and size_bytes >= unit_val * base:
        unit_idx += 1
        unit_val *= base
    tenths = (size_bytes * 10 + unit_val - 1) // unit_val
    if tenths < 100:
        return f"{tenths // 10}.{tenths % 10}{suffixes[unit_idx]}"
    whole = (size_bytes + unit_val - 1) // unit_val
    if whole >= base and unit_idx + 1 < len(suffixes):
        unit_idx += 1
        unit_val *= base
        tenths = (size_bytes * 10 + unit_val - 1) // unit_val
        if tenths < 100:
            return f"{tenths // 10}.{tenths % 10}{suffixes[unit_idx]}"
        whole = (size_bytes + unit_val - 1) // unit_val
    return f"{whole}{suffixes[unit_idx]}"


class _statobj:
    """
    Transform a tuple into a stat object
    """

    def __init__(
        self,
        st_mode: int,
        st_ino: int,
        st_dev: int,
        st_nlink: int,
        st_uid: int,
        st_gid: int,
        st_size: int,
        st_atime: float,
        st_mtime: float,
        st_ctime: float,
    ) -> None:
        self.st_mode: int = st_mode
        self.st_ino: int = st_ino
        self.st_dev: int = st_dev
        self.st_nlink: int = st_nlink
        self.st_uid: int = st_uid
        self.st_gid: int = st_gid
        self.st_size: int = st_size
        self.st_atime: float = st_atime
        self.st_mtime: float = st_mtime
        self.st_ctime: float = st_ctime


class TooManyLevels(Exception):
    """
    62 ELOOP Too many levels of symbolic links.  A path name lookup involved more than 8 symbolic links.
    raise OSError(errno.ELOOP, os.strerror(errno.ENOENT))
    """


class FileNotFound(Exception):
    """
    raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
    """


class PermissionDenied(Exception):
    """
    Our implementation is rather naive for now

    * TODO: Top-level /proc should return 'no such file' not 'permission
            denied'. However this seems to vary based on kernel version.

    $ sudo touch /sys/.nippon
    touch: cannot touch '/sys/.nippon': Permission denied
    $ sudo touch /proc/test
    touch: cannot touch '/proc/test': No such file or directory
    $ sudo touch /dev/pts/test
    touch: cannot touch '/dev/pts/test': Permission denied
    $ sudo touch /proc/sys/fs/binfmt_misc/.nippon
    touch: cannot touch '/proc/sys/fs/binfmt_misc/.nippon': Permission denied
    $ sudo touch /sys/fs/fuse/connections/.nippon
    touch: cannot touch '/sys/fs/fuse/connections/.nippon': Permission denied
    """


class OperationNotPermitted(Exception):
    """Raised when an ext2/3/4 file attribute (e.g. immutable 'i' or
    append-only 'a') forbids an operation (EPERM)."""


# e2fsprogs 1.46.5 lsattr display order (22 flags).
LSATTR_ORDER = "suSDiadAcEjItTeCxFNPVm"


def _clone_node(
    node: Node,
    _ac: int = A_CONTENTS,
    _at: int = A_TYPE,
    _td: int = T_DIR,
    _seq: tuple[type, ...] = _SEQ,
) -> list[Any]:
    """Fast structural clone of a filesystem Node tree into mutable lists.

    Nodes are positional sequences whose scalar fields (str, int, float, bytes,
    None) are immutable; only A_CONTENTS on directories holds child Nodes.
    """
    cloned = list(node)
    contents = cloned[_ac]
    if cloned[_at] == _td and isinstance(contents, _seq):
        cloned[_ac] = [_clone_node(c) for c in contents]
    elif isinstance(contents, _seq):
        cloned[_ac] = list(contents)
    return cloned


def _clone_node_rekey(
    node: Node,
    old_attrs: dict[int, tuple[Node, set[str]]],
    new_attrs: dict[int, tuple[Node, set[str]]],
) -> list[Any]:
    """Structural clone that also preserves file_attrs keyed by id(node)."""
    cloned = list(node)
    contents = cloned[A_CONTENTS]
    if cloned[A_TYPE] == T_DIR and isinstance(contents, _SEQ):
        cloned[A_CONTENTS] = [
            _clone_node_rekey(c, old_attrs, new_attrs) for c in contents
        ]
    elif isinstance(contents, _SEQ):
        cloned[A_CONTENTS] = list(contents)
    entry = old_attrs.get(id(node))
    if entry is not None:
        new_attrs[id(cloned)] = (cloned, set(entry[1]))
    return cloned


class HoneyPotFilesystem:
    _log = Logger()

    # The session's event emitter, bound by the SFTP adapter; file writes
    # reaching close() only arrive through SFTP.
    events: EventLog

    def __init__(self, arch: str, home: str) -> None:
        try:
            # Shared immutable tuple base tree across all sessions. Mutating
            # operations copy only the ancestor spine (_cow_path), so read-only
            # sessions perform zero copying and writes copy <1 KiB.
            self.fs: Node = honeyfs.get_tree()
        except Exception:
            self._log.failure("ERROR: Failed to load filesystem")
            sys.exit(2)
        self._private_fs: bool = False
        self._full_private_fs: bool = False
        # (SwapTotal, SwapFree) in kB once swapon/swapoff changed this
        # session's /proc/swaps; the generated /proc/meminfo reports it.
        self.swap_kb: tuple[int, int] | None = None

        # Keep track of arch so we can return appropriate binary
        self.arch: str = arch
        self.home: str = home

        # Keep track of open file descriptors
        self.tempfiles: dict[int, str] = {}
        self.filenames: dict[int, str] = {}

        # Keep count of new files, so we can have an artificial limit
        self.newcount: int = 0

        # Real files this connection created to hold what it writes, each
        # mapped to the emulated path it was written to. Only these are
        # written in place; at logout they are stored by hash.
        self.backing_files: dict[str, str] = {}

        # Files whose contents are generated when read, like a kernel's /proc
        # entries: path -> function returning the current contents.
        self.generated_files: dict[str, Callable[[], bytes]] = {}

        # Per-node ext2/3/4 attributes (chattr/lsattr) keyed by id(node).
        # Keeping a reference to the node prevents id reuse while live.
        self.file_attrs: dict[int, tuple[Node, set[str]]] = {}

        # If the operator has set contents_path, walk it and mark
        # A_REALFILE on matching pickle entries so file_contents reads
        # from disk. When unset (the default), every file is served from
        # the pickle's A_CONTENTS bytes.
        contents_path = CowrieConfig.get("honeypot", "contents_path", fallback="")
        if contents_path:
            try:
                self.init_honeyfs(contents_path)
            except Exception as e:
                self._log.info("Failed to load honeyfs {error!r}", error=e)

    def _thaw_node(self, node: Node) -> list[Any]:
        """Shallowly copy a single immutable tuple node into a mutable list.

        For directories, A_CONTENTS becomes a shallow list whose child entries
        remain shared immutable tuples until individually mutated. Any
        file_attrs entry keyed by id(node) is rekeyed to the new mutable list.
        """
        if isinstance(node, list):
            if node[A_TYPE] == T_DIR and isinstance(node[A_CONTENTS], tuple):
                node[A_CONTENTS] = list(node[A_CONTENTS])
            return node
        mutable = list(node)
        if mutable[A_TYPE] == T_DIR and isinstance(mutable[A_CONTENTS], _SEQ):
            mutable[A_CONTENTS] = list(mutable[A_CONTENTS])
        entry = self.file_attrs.pop(id(node), None)
        if entry is not None:
            self.file_attrs[id(mutable)] = (mutable, set(entry[1]))
        self._private_fs = True
        return mutable

    def _cow_path(
        self, path: str, follow_symlinks: bool = True, _depth: int = 0
    ) -> list[Any] | None:
        """Ancestor-spine copy-on-write for ``path``.

        Thaws only the nodes along the path from ``/`` to ``path`` (following
        symlinks the same way ``getfile`` does), returning the mutable list
        node at ``path`` or ``None`` if ``path`` does not exist. All sibling
        subtrees remain untouched shared immutable tuples.
        """
        if _depth > 40:
            return None
        # First verify the path exists without mutating anything on miss.
        if _depth == 0 and self.getfile(path, follow_symlinks=follow_symlinks) is None:
            return None
        root = self._thaw_node(self.fs)
        self.fs = root
        if path in ("", "/"):
            return root
        pieces = [piece for piece in path.strip("/").split("/") if piece]
        if not pieces:
            return root
        curr: list[Any] = root
        for idx, piece in enumerate(pieces):
            if curr[A_TYPE] != T_DIR or not isinstance(curr[A_CONTENTS], list):
                return None
            children = curr[A_CONTENTS]
            pos = -1
            child: Node | None = None
            for i, cand in enumerate(children):
                if cand[A_NAME] == piece:
                    pos = i
                    child = cand
                    break
            if child is None:
                return None
            is_last = idx == len(pieces) - 1
            if child[A_TYPE] == T_LINK and (not is_last or follow_symlinks):
                target = child[A_TARGET]
                if not target:
                    return None
                resolved = target if target.startswith("/") else "/" + target
                if not is_last:
                    resolved = resolved.rstrip("/") + "/" + "/".join(pieces[idx + 1 :])
                return self._cow_path(
                    resolved, follow_symlinks=follow_symlinks, _depth=_depth + 1
                )
            mutable_child = self._thaw_node(child)
            if mutable_child is not child:
                children[pos] = mutable_child
            curr = mutable_child
        return curr

    def _cow_dir_children(
        self, path: str, follow_symlinks: bool = True
    ) -> list[Node]:
        """Return the mutable children list of the directory at ``path`` via
        ancestor-spine COW, raising FileNotFound or NotADirectoryError."""
        node = self._cow_path(path, follow_symlinks=follow_symlinks)
        if node is None:
            raise FileNotFound
        if node[A_TYPE] != T_DIR:
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
        if isinstance(node[A_CONTENTS], tuple):
            node[A_CONTENTS] = list(node[A_CONTENTS])
        return node[A_CONTENTS]  # type: ignore[no-any-return]

    def _ensure_private_fs(self, path: str | None = None) -> None:
        """Ensure the filesystem (or a specific path spine) is privately mutable.

        When ``path`` is given, performs O(depth) ancestor-spine COW only.
        When ``path`` is omitted (legacy callers/tests that subsequently mutate
        arbitrary nodes returned by ``getfile()``), performs a full structural
        clone once per session.
        """
        if path is not None:
            self._cow_path(path)
            return
        if not self._full_private_fs:
            if self.file_attrs:
                new_attrs: dict[int, tuple[Node, set[str]]] = {}
                self.fs = _clone_node_rekey(self.fs, self.file_attrs, new_attrs)
                self.file_attrs = new_attrs
            else:
                self.fs = _clone_node(self.fs)
            self._private_fs = True
            self._full_private_fs = True

    def init_honeyfs(self, honeyfs_path: str) -> None:
        """
        Explore the honeyfs at 'honeyfs_path' and set all A_REALFILE attributes on
        the virtual filesystem.
        """
        for path, _directories, filenames in os.walk(honeyfs_path):
            for filename in filenames:
                realfile_path: str = os.path.join(path, filename)
                virtual_path: str = "/" + os.path.relpath(realfile_path, honeyfs_path)

                probe: Node | None = self.getfile(virtual_path, follow_symlinks=False)
                if probe and probe[A_TYPE] == T_FILE:
                    f = self._cow_path(virtual_path, follow_symlinks=False)
                    if f is not None:
                        self.update_realfile(f, realfile_path)

    def resolve_path(self, pathspec: str, cwd: str) -> str:
        """
        This function does not need to be in this class, it has no dependencies
        """
        cwdpieces: list[str] = []

        # If a path within home directory is specified, convert it to an absolute path
        if pathspec.startswith("~/"):
            path = self.home + pathspec[1:]
        else:
            path = pathspec

        pieces = path.rstrip("/").split("/")

        if path.startswith("/"):
            cwdpieces = []
        else:
            cwdpieces = [x for x in cwd.split("/") if len(x)]

        while 1:
            if not pieces:
                break
            piece = pieces.pop(0)
            if piece == "..":
                if cwdpieces:
                    cwdpieces.pop()
                continue
            if piece in (".", ""):
                continue
            cwdpieces.append(piece)

        return "/{}".format("/".join(cwdpieces))

    def get_path(self, path: str, follow_symlinks: bool = True) -> Node:
        """
        This returns the children of the directory node at path. Raises
        FileNotFound if the path does not resolve, or NotADirectoryError if
        path is not a directory.
        """
        node = self.getfile(path, follow_symlinks=follow_symlinks)
        if node is None:
            raise FileNotFound
        if node[A_TYPE] != T_DIR:
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
        return node[A_CONTENTS]  # type: ignore[no-any-return]

    def exists(self, path: str) -> bool:
        """
        Return True if path refers to an existing path.
        Returns False for broken symbolic links.
        """
        f: Node | None = self.getfile(path, follow_symlinks=True)
        if f is not None:
            return True
        return False

    def lexists(self, path: str) -> bool:
        """
        Return True if path refers to an existing path.
        Returns True for broken symbolic links.
        """
        f: Node | None = self.getfile(path, follow_symlinks=False)
        if f is not None:
            return True
        return False

    def backing_file_paths(self) -> dict[str, str]:
        """Map each of this connection's backing files to the emulated path
        that holds it now. A file deleted from the tree keeps the path it
        was written to."""
        paths = dict(self.backing_files)
        if not paths:
            return paths
        stack: list[tuple[str, Node]] = [("", self.fs)]
        while stack:
            dirpath, directory = stack.pop()
            for entry in directory[A_CONTENTS]:
                path = f"{dirpath}/{entry[A_NAME]}"
                if entry[A_TYPE] == T_DIR:
                    stack.append((path, entry))
                elif entry[A_REALFILE] in self.backing_files:
                    paths[entry[A_REALFILE]] = path
        return paths

    def update_realfile(self, f: Node | None, realfile: str) -> None:
        if f is None:
            return
        if (
            not f[A_REALFILE]
            and os.path.exists(realfile)
            and not os.path.islink(realfile)
            and os.path.isfile(realfile)
            and f[A_SIZE] < 25000000
        ):
            f[A_REALFILE] = realfile

    def getfile(
        self, path: str, follow_symlinks: bool = True, _depth: int = 0
    ) -> Node | None:
        """
        This returns the Cowrie file system object for a path
        """
        if _depth > 40:
            return None
        if path == "/":
            return self.fs
        pieces: list[str] = [piece for piece in path.strip("/").split("/") if piece]
        cwd: str = ""
        p: Node | None = self.fs
        for idx, piece in enumerate(pieces):
            if not isinstance(p, _SEQ) or not isinstance(p[A_CONTENTS], _SEQ):
                # missing, or an attempt to descend into a non-directory
                return None
            if piece not in [x[A_NAME] for x in p[A_CONTENTS]]:
                return None
            for x in p[A_CONTENTS]:
                if x[A_NAME] == piece:
                    if idx == len(pieces) - 1 and not follow_symlinks:
                        p = x
                    elif x[A_TYPE] == T_LINK:
                        if not x[A_TARGET]:
                            # Empty target (e.g. a /proc/<pid>/cwd link
                            # captured with no destination): a broken link.
                            return None
                        if x[A_TARGET][0] == "/":
                            # Absolute link
                            fileobj = self.getfile(
                                x[A_TARGET],
                                follow_symlinks=follow_symlinks,
                                _depth=_depth + 1,
                            )
                        else:
                            # Relative link
                            fileobj = self.getfile(
                                "/".join((cwd, x[A_TARGET])),
                                follow_symlinks=follow_symlinks,
                                _depth=_depth + 1,
                            )
                        if not fileobj:
                            # Broken link
                            return None
                        p = fileobj
                    else:
                        p = x
                    break
            # cwd = '/'.join((cwd, piece))
        return p

    def file_contents(self, target: str) -> bytes:
        """
        Retrieve the content of a file in the honeyfs
        It follows links.
        It retrieves the content in this order
        1) if there's honeyfs, (A_REALFILE)
        2) built-in contents (A_CONTENTS) from the pickle file
        3) a generic binary header
        """
        path: str = self.resolve_path(target, posixpath.dirname(target))
        if not path or not self.exists(path):
            raise FileNotFound
        f: Node | None = self.getfile(path)
        if f is None:
            raise FileNotFound
        if f[A_TYPE] == T_DIR:
            raise IsADirectoryError
        if path in self.generated_files:
            return self.generated_files[path]()
        if f[A_TYPE] == T_FILE and f[A_REALFILE]:
            return Path(f[A_REALFILE]).read_bytes()
        if f[A_TYPE] == T_FILE and self.has_stored_bytes(f):
            return bytes(f[A_CONTENTS])
        if f[A_TYPE] == T_FILE and f[A_SIZE] == 0:
            # Zero-byte file lacking A_REALFILE backing: probably empty.
            # (The exceptions to this are some system files in /proc and /sys,
            # but it's likely better to return nothing than suspiciously fail.)
            return b""
        if f[A_TYPE] == T_FILE and path.endswith(".safetensors"):
            return _safetensors_head(path, int(f[A_SIZE]))
        if f[A_TYPE] == T_FILE and elfsynth.wants_synthesis(
            path, f[A_SIZE], bool(f[A_MODE] & stat.S_IXUSR)
        ):
            # A binary listed without contents reads as an image of its
            # listed size, the same bytes on every read.
            # Keyed by the canonical path, so /bin/uname and /usr/bin/uname
            # (one file through the merged-/usr symlink) hash the same.
            origin = self.content_origin(path, f)
            canonical = self.canonical_path(origin, "/", "e") or origin
            image = elfsynth.synthesize(canonical, f[A_SIZE], self.arch)
            if image is not None:
                return image
        if f[A_TYPE] == T_FILE and f[A_MODE] & stat.S_IXUSR:
            return read_data_bytes("arch", self.arch)
        return b""

    @staticmethod
    def mark_copy_origin(clone: list[Any], src_path: str) -> None:
        """Record on a cp or hard-link clone of a regular file the path it was
        copied from, in the A_TARGET slot regular files leave unused. A file
        with no stored bytes reads as an image synthesized from its path, so
        without this a copy of /bin/uname would hash differently from the
        original and run as an unknown binary. A clone of a clone keeps the
        first origin."""
        if (
            clone[A_TYPE] == T_FILE
            and not HoneyPotFilesystem.has_stored_bytes(clone)
            and not clone[A_TARGET]
            and src_path.startswith("/")
        ):
            clone[A_TARGET] = src_path

    @staticmethod
    def content_origin(path: str, node: Node) -> str:
        """The path whose contents a regular file stands for: the original it
        was copied or hard-linked from (see :meth:`mark_copy_origin`), or its
        own path. Once bytes are written to it, it stands for itself."""
        origin = node[A_TARGET] if node[A_TYPE] == T_FILE else None
        if (
            isinstance(origin, str)
            and origin.startswith("/")
            and not HoneyPotFilesystem.has_stored_bytes(node)
        ):
            return origin
        return path

    @staticmethod
    def has_stored_bytes(node: Node) -> bool:
        """Whether a regular file's A_CONTENTS holds its bytes. Empty bytes
        on a file whose listed size is not zero are a placeholder, not
        contents: such a file reads as an image synthesized from its path,
        the same as one stored with no contents at all, so ``sha256sum``
        and ``file`` agree with the size ``ls`` reports."""
        contents = node[A_CONTENTS]
        return isinstance(contents, bytes) and (len(contents) > 0 or not node[A_SIZE])

    def link_entry(self, entry: Node, dirpath: str) -> None:
        """Insert entry into the directory at dirpath, replacing any existing
        entry with the same name so a directory never holds two entries under
        one name.

        The caller owns entry: it must not still be linked elsewhere in the
        tree (move callers unlink_entry it from its old parent first).
        """
        directory = self._cow_dir_children(dirpath)
        name = entry[A_NAME]
        for existing in [x for x in directory if x[A_NAME] == name]:
            if existing is not entry:
                self.drop_attrs(existing)
            directory.remove(existing)
        directory.append(entry)

    def unlink_entry(self, entry: Node, dirpath: str) -> None:
        """Remove entry from the directory at dirpath."""
        directory = self._cow_dir_children(dirpath)
        try:
            directory.remove(entry)
        except ValueError:
            # If entry was thawed/replaced, remove by name match.
            for idx, existing in enumerate(directory):
                if existing is entry or existing[A_NAME] == entry[A_NAME]:
                    directory.pop(idx)
                    return
            raise

    def mkfile(
        self,
        path: str,
        uid: int,
        gid: int,
        size: int,
        mode: int,
        ctime: float | None = None,
        check_attrs: bool = True,
    ) -> bool:
        if self.newcount > 10000:
            return False
        if ctime is None:
            ctime = time.time()
        clean: str = path.rstrip("/")
        if not clean:
            raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), path)
        _path: str = posixpath.dirname(clean) or "/"

        if any([_path.startswith(_p) for _p in SPECIAL_PATHS]):
            raise PermissionDenied

        if check_attrs:
            self.check_write(clean, append=False)

        _dir = self._cow_dir_children(_path)
        outfile: str = posixpath.basename(clean)
        if outfile in [x[A_NAME] for x in _dir]:
            existing = next(x for x in _dir if x[A_NAME] == outfile)
            if existing[A_TYPE] == T_DIR:
                raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), path)
            self.drop_attrs(existing)
            _dir.remove(existing)
        _dir.append([outfile, T_FILE, uid, gid, size, mode, ctime, [], None, None])
        self.newcount += 1
        return True

    def mkdir(
        self,
        path: str,
        uid: int,
        gid: int,
        size: int,
        mode: int,
        ctime: float | None = None,
    ) -> None:
        if self.newcount > 10000:
            raise OSError(errno.EDQUOT, os.strerror(errno.EDQUOT), path)
        if ctime is None:
            ctime = time.time()
        if not path.strip("/"):
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), path)
        parent = posixpath.dirname(path.rstrip("/")) or "/"
        if self.is_immutable(parent, follow_symlinks=True):
            raise OSError(errno.EPERM, "Operation not permitted", path)
        try:
            directory = self._cow_dir_children(posixpath.dirname(path.strip("/")))
        except (IndexError, FileNotFound):
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), path) from None
        directory.append(
            [
                posixpath.basename(path),
                T_DIR,
                uid,
                gid,
                size,
                mode,
                ctime,
                [],
                None,
                None,
            ]
        )
        self.newcount += 1

    # -- ext2/3/4 file attributes (chattr / lsattr) -------------------------

    def get_attrs(
        self, path_or_node: str | Node, follow_symlinks: bool = True
    ) -> set[str]:
        """Return the set of attribute flag characters for a path or node."""
        node: Node | None
        if isinstance(path_or_node, str):
            node = self.getfile(path_or_node, follow_symlinks=follow_symlinks)
        else:
            node = path_or_node
        if node is None:
            return set()
        stored = self.file_attrs.get(id(node))
        if stored is not None:
            return set(stored[1])
        if node[A_TYPE] in (T_FILE, T_DIR):
            return {"e"}
        return set()

    def format_attrs(
        self, path_or_node: str | Node, follow_symlinks: bool = True
    ) -> str:
        """Format attributes as the 22-character e2fsprogs 1.46.5 lsattr string."""
        attrs = self.get_attrs(path_or_node, follow_symlinks=follow_symlinks)
        return "".join(ch if ch in attrs else "-" for ch in LSATTR_ORDER)

    def set_attrs(
        self,
        path: str,
        *,
        add: set[str] | None = None,
        remove: set[str] | None = None,
        exact: set[str] | None = None,
    ) -> None:
        """Update ext2/3/4 attribute flags on ``path``."""
        node = self._cow_path(path, follow_symlinks=True)
        if node is None:
            raise FileNotFound
        if exact is not None:
            new = set(exact)
        else:
            new = self.get_attrs(node)
            if add:
                new.update(add)
            if remove:
                new.difference_update(remove)
        if node[A_TYPE] in (T_FILE, T_DIR):
            new.add("e")
        self.file_attrs[id(node)] = (node, new)

    def drop_attrs(self, node: Node) -> None:
        """Drop stored attributes for ``node`` (and its children if a directory)."""
        self.file_attrs.pop(id(node), None)
        if node[A_TYPE] == T_DIR and isinstance(node[A_CONTENTS], _SEQ):
            for child in node[A_CONTENTS]:
                self.drop_attrs(child)

    def is_immutable(
        self, path_or_node: str | Node, follow_symlinks: bool = False
    ) -> bool:
        return "i" in self.get_attrs(path_or_node, follow_symlinks=follow_symlinks)

    def is_append_only(
        self, path_or_node: str | Node, follow_symlinks: bool = False
    ) -> bool:
        return "a" in self.get_attrs(path_or_node, follow_symlinks=follow_symlinks)

    def is_protected(
        self, path_or_node: str | Node, follow_symlinks: bool = False
    ) -> bool:
        attrs = self.get_attrs(path_or_node, follow_symlinks=follow_symlinks)
        return "i" in attrs or "a" in attrs

    def check_write(self, path: str, *, append: bool = False) -> None:
        """Raise OperationNotPermitted if writing/creating ``path`` is forbidden."""
        target = self.getfile(path, follow_symlinks=True)
        if target is not None:
            attrs = self.get_attrs(target)
            if "i" in attrs:
                raise OperationNotPermitted(path)
            if "a" in attrs and not append:
                raise OperationNotPermitted(path)
        else:
            parent = posixpath.dirname(path.rstrip("/")) or "/"
            if self.is_immutable(parent, follow_symlinks=True):
                raise OperationNotPermitted(path)

    def check_unlink(self, path: str) -> None:
        """Raise OperationNotPermitted if unlinking ``path`` is forbidden."""
        p = path.rstrip("/") or "/"
        target = self.getfile(p, follow_symlinks=False)
        if target is not None and self.is_protected(target):
            raise OperationNotPermitted(path)
        parent = posixpath.dirname(p) or "/"
        if self.is_protected(parent, follow_symlinks=True):
            raise OperationNotPermitted(path)

    def check_modify_meta(self, path: str) -> None:
        """Raise OperationNotPermitted if chmod/chown/utime on ``path`` is forbidden."""
        target = self.getfile(path, follow_symlinks=True)
        if target is not None and self.is_protected(target):
            raise OperationNotPermitted(path)

    def check_rename(self, oldpath: str, newpath: str) -> None:
        """Raise OperationNotPermitted if renaming ``oldpath`` to ``newpath`` is forbidden."""
        self.check_unlink(oldpath)
        dest_node = self.getfile(newpath.rstrip("/") or "/", follow_symlinks=False)
        if dest_node is not None:
            self.check_unlink(newpath)
        else:
            dest_parent = posixpath.dirname(newpath.rstrip("/")) or "/"
            if self.is_immutable(dest_parent, follow_symlinks=True):
                raise OperationNotPermitted(newpath)

    def is_executable(self, path: str, uid: int, gid: int) -> bool:
        """
        Return True if the user uid/gid may execute the file at path, picking
        the owner, group or other execute bit the way the kernel does. Root may
        execute any file that has at least one execute bit set.
        """
        f: Node | None = self.getfile(path)
        if f is None:
            return False
        mode = f[A_MODE]
        if uid == 0:
            return bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        if f[A_UID] == uid:
            return bool(mode & stat.S_IXUSR)
        if f[A_GID] == gid:
            return bool(mode & stat.S_IXGRP)
        return bool(mode & stat.S_IXOTH)

    def is_readable(self, path: str, uid: int, gid: int) -> bool:
        """Check UNIX read permission bits for uid/gid against a file node."""
        if uid == 0:
            return True
        f: Node | None = self.getfile(path)
        if f is None:
            return True
        mode = f[A_MODE]
        if f[A_UID] == uid:
            return bool(mode & stat.S_IRUSR)
        if f[A_GID] == gid:
            return bool(mode & stat.S_IRGRP)
        return bool(mode & stat.S_IROTH)

    def isfile(self, path: str) -> bool:
        """
        Return True if path is an existing regular file. This follows symbolic
        links, so both islink() and isfile() can be true for the same path.
        """
        try:
            f: Node | None = self.getfile(path)
        except Exception:
            return False
        if f is None:
            return False
        if f[A_TYPE] == T_FILE:
            return True
        return False

    def islink(self, path: str) -> bool:
        """
        Return True if path refers to a directory entry that is a symbolic
        link.
        """
        try:
            f: Node | None = self.getfile(path, follow_symlinks=False)
        except Exception:
            return False
        if f is None:
            return False
        if f[A_TYPE] == T_LINK:
            return True
        return False

    def isdir(self, path: str) -> bool:
        """
        Return True if path is an existing directory.
        This follows symbolic links, so both islink() and isdir() can be true for the same path.
        """
        if path == "/":
            return True
        try:
            directory = self.getfile(path)
        except Exception:
            directory = None
        if directory is None:
            return False
        if directory[A_TYPE] == T_DIR:
            return True
        return False

    # Below additions for SFTP support, try to keep functions here similar to os.*

    def open(self, filename: str, openFlags: int, mode: int) -> int | None:
        """
        #log.msg("fs.open %s" % filename)

        #if (openFlags & os.O_APPEND == os.O_APPEND):
        #    log.msg("fs.open append")

        #if (openFlags & os.O_CREAT == os.O_CREAT):
        #    log.msg("fs.open creat")

        #if (openFlags & os.O_TRUNC == os.O_TRUNC):
        #    log.msg("fs.open trunc")

        #if (openFlags & os.O_EXCL == os.O_EXCL):
        #    log.msg("fs.open excl")

        # treat O_RDWR same as O_WRONLY
        """
        if openFlags & os.O_WRONLY == os.O_WRONLY or openFlags & os.O_RDWR == os.O_RDWR:
            existing = self.getfile(filename)
            if existing is not None and existing[A_TYPE] == T_DIR:
                raise OSError(errno.EISDIR, os.strerror(errno.EISDIR), filename)
            if (openFlags & os.O_CREAT) and (openFlags & os.O_EXCL) and existing is not None:
                raise OSError(errno.EEXIST, os.strerror(errno.EEXIST), filename)
            if not (openFlags & os.O_CREAT) and existing is None:
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), filename)
            # Host temp files always use restrictive 0o600 permissions and
            # O_CREAT so FXF_WRITE without FXF_CREAT does not fail on the new
            # backing file and attacker-supplied mode bits never reach the host.
            hostmode: int = 0o600
            hostfile: str = temp_download_path("sftp")
            self.mkfile(
                filename,
                0,
                0,
                0,
                stat.S_IFREG | (mode & 0o7777),
                check_attrs=False,
            )
            hostflags: int = openFlags | os.O_CREAT | getattr(os, "O_BINARY", 0)
            fd = os.open(hostfile, hostflags, hostmode)
            self.update_realfile(self.getfile(filename), hostfile)
            self.tempfiles[fd] = hostfile
            self.filenames[fd] = filename
            return fd

        # TODO: throw exception
        if openFlags & os.O_RDONLY == os.O_RDONLY:
            return None

        # TODO: throw exception
        return None

    def read(self, fd: int, n: int) -> bytes:
        # this should not be called, we intercept at readChunk
        raise NotImplementedError

    def write(self, fd: int, string: bytes) -> int:
        return os.write(fd, string)

    def close(self, fd: int) -> None:
        if not fd:
            return
        # Close the descriptor before renaming or removing the temp file.
        # POSIX allows both while a handle is still open, but Windows refuses
        # them with PermissionError, which ends the upload.
        os.close(fd)
        hasher = hashlib.sha256()
        with open(self.tempfiles[fd], "rb") as f:
            while chunk := f.read(1024 * 1024):
                hasher.update(chunk)
        shasum: str = hasher.hexdigest()
        shasumfile: str = CowrieConfig.get("honeypot", "download_path") + "/" + shasum
        if os.path.exists(shasumfile):
            os.remove(self.tempfiles[fd])
        else:
            os.rename(self.tempfiles[fd], shasumfile)
        fnode = self._cow_path(self.filenames[fd], follow_symlinks=True)
        if fnode is not None and fnode[A_REALFILE] == self.tempfiles[fd]:
            fnode[A_REALFILE] = None
        self.update_realfile(fnode, shasumfile)
        self.events.dispatch(
            "cowrie.session.file_upload",
            'SFTP Uploaded file "%(filename)s" to %(outfile)s',
            filename=posixpath.basename(self.filenames[fd]),
            outfile=shasumfile,
            shasum=shasum,
        )
        del self.tempfiles[fd]
        del self.filenames[fd]

    def lseek(self, fd: int, offset: int, whence: int) -> int:
        if not fd:
            return True
        return os.lseek(fd, offset, whence)

    def mkdir2(self, path: str) -> None:
        """
        FIXME mkdir() name conflicts with existing mkdir
        """
        directory: Node | None = self.getfile(path)
        if directory:
            raise OSError(errno.EEXIST, os.strerror(errno.EEXIST), path)
        self.mkdir(path, 0, 0, 4096, 16877)

    def rmdir(self, path: str) -> bool:
        p: str = path.rstrip("/")
        name: str = posixpath.basename(p)
        parent: str = posixpath.dirname(p)
        directory: Node | None = self.getfile(p, follow_symlinks=False)
        if not directory:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), p)
        if directory[A_TYPE] != T_DIR:
            raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), p)
        if len(self.get_path(p)) > 0:
            raise OSError(errno.ENOTEMPTY, os.strerror(errno.ENOTEMPTY), p)
        self.check_unlink(p)
        pdir = self._cow_dir_children(parent, follow_symlinks=True)
        for i in pdir[:]:
            if i[A_NAME] == name:
                self.drop_attrs(i)
                pdir.remove(i)
                return True
        return False

    def utime(self, path: str, _atime: float, mtime: float) -> None:
        self.check_modify_meta(path)
        p: list[Any] | None = self._cow_path(path, follow_symlinks=True)
        if not p:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        p[A_CTIME] = mtime

    def chmod(self, path: str, perm: int) -> None:
        self.check_modify_meta(path)
        p: list[Any] | None = self._cow_path(path, follow_symlinks=True)
        if not p:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        p[A_MODE] = stat.S_IFMT(p[A_MODE]) | perm

    def chown(self, path: str, uid: int, gid: int) -> None:
        self.check_modify_meta(path)
        p: list[Any] | None = self._cow_path(path, follow_symlinks=True)
        if not p:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        if uid != -1:
            p[A_UID] = uid
        if gid != -1:
            p[A_GID] = gid

    def remove(self, path: str) -> None:
        self.check_unlink(path)
        p: Node | None = self.getfile(path, follow_symlinks=False)
        if not p:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        self.drop_attrs(p)
        self.unlink_entry(p, posixpath.dirname(path))

    def readlink(self, path: str) -> str:
        p: Node | None = self.getfile(path, follow_symlinks=False)
        if not p:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        if not p[A_MODE] & stat.S_IFLNK:
            raise OSError
        return self.link_text(path, p)

    # Top-level directories that are symlinks into /usr on a merged-/usr
    # system such as Ubuntu 22.04.
    _USRMERGE_DIRS = ("bin", "sbin", "lib", "lib32", "lib64", "libx32")

    def link_text(self, path: str, node: Node | None = None) -> str:
        """The target of the symlink at ``path`` as readlink(2) returns it.

        createfs stores a link's target already resolved, relative to the
        root ("usr/bin/dash" for /usr/bin/sh -> dash), which is how getfile
        follows it; the link's size is still the length of the target as
        written. Of the ways the target could have been written -- relative
        to the link's directory, absolute, or through a merged-/usr alias
        such as /lib -- return the one whose length matches."""
        if node is None:
            node = self.getfile(path, follow_symlinks=False)
            if node is None:
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        target: str = node[A_TARGET] or ""
        # Absolute targets, and the kernel's anonymous ones (net:[4026531840],
        # pipe:[81234]) under /proc, read back as written.
        if target.startswith("/") or ":[" in target:
            return target
        absolute = "/" + target
        linkdir = posixpath.dirname(path) or "/"
        candidates = [posixpath.relpath(absolute, linkdir), absolute]
        parts = absolute.split("/")
        if len(parts) > 3 and parts[1] == "usr" and parts[2] in self._USRMERGE_DIRS:
            short = "/" + "/".join(parts[2:])
            candidates += [posixpath.relpath(short, linkdir), short]
        candidates.append(target)
        for candidate in candidates:
            if len(candidate) == node[A_SIZE]:
                return candidate
        return candidates[0]

    def canonical_path(self, path: str, cwd: str, mode: str = "f") -> str | None:
        """Resolve every symlink and "."/".." in ``path``, as readlink -f/-e/-m
        and realpath do. ``mode`` "e" requires every component to exist, "f"
        all but the last, "m" none. Returns None when that fails (or on a
        symlink loop)."""
        if not path.startswith("/"):
            path = posixpath.join(cwd, path)
        pending = [p for p in path.split("/") if p]
        resolved = "/"
        hops = 0
        while pending:
            piece = pending.pop(0)
            if piece == ".":
                continue
            if piece == "..":
                resolved = posixpath.dirname(resolved) or "/"
                continue
            candidate = posixpath.join(resolved, piece)
            node = self.getfile(candidate, follow_symlinks=False)
            if node is None:
                if mode == "e" or (mode == "f" and pending):
                    return None
                resolved = candidate
                continue
            if node[A_TYPE] == T_LINK:
                hops += 1
                if hops > 40:
                    return None
                target = self.link_text(candidate, node)
                if target.startswith("/"):
                    resolved = "/"
                pending = [p for p in target.split("/") if p] + pending
                continue
            if pending and node[A_TYPE] != T_DIR and mode != "m":
                return None
            resolved = candidate
        return resolved

    def symlink(self, targetPath: str, linkPath: str) -> None:
        raise NotImplementedError

    def rename(self, oldpath: str, newpath: str) -> None:
        """Move oldpath to newpath, replacing newpath if it already exists —
        the rename(2) semantics real mv(1) and the SFTP client rely on.
        """
        self.check_rename(oldpath, newpath)
        old: list[Any] | None = self._cow_path(oldpath, follow_symlinks=False)
        if not old:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        self.unlink_entry(old, posixpath.dirname(oldpath))
        old[A_NAME] = posixpath.basename(newpath)
        self.link_entry(old, posixpath.dirname(newpath))

    def listdir(self, path: str) -> list[str]:
        names: list[str] = [x[A_NAME] for x in self.get_path(path)]
        return names

    def lstat(self, path: str) -> _statobj:
        return self.stat(path, follow_symlinks=False)

    def stat(self, path: str, follow_symlinks: bool = True) -> _statobj:
        p: Node | None
        if path == "/":
            p = ["/", T_DIR, 0, 0, 4096, 16877, time.time(), [], None, None]
        else:
            p = self.getfile(path, follow_symlinks=follow_symlinks)

        if not p:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))

        ino = int.from_bytes(hashlib.blake2b(path.encode("utf-8", "surrogateescape"), digest_size=4).digest(), "big") or 1
        return _statobj(
            p[A_MODE],
            ino,
            2304,
            1,
            p[A_UID],
            p[A_GID],
            p[A_SIZE],
            p[A_CTIME],
            p[A_CTIME],
            p[A_CTIME],
        )

    def realpath(self, path: str) -> str:
        return path

    def update_size(self, filename: str, size: int) -> None:
        probe: Node | None = self.getfile(filename)
        if not probe or probe[A_TYPE] != T_FILE:
            return
        f: list[Any] | None = self._cow_path(filename, follow_symlinks=True)
        if not f:
            return
        f[A_SIZE] = size
