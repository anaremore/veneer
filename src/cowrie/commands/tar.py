# SPDX-FileCopyrightText: 2009-2011 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2025 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import posixpath
import tarfile
import time

from twisted.logger import Logger

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import (
    A_CONTENTS,
    A_CTIME,
    A_GID,
    A_MODE,
    A_NAME,
    A_REALFILE,
    A_SIZE,
    A_TARGET,
    A_TYPE,
    A_UID,
    T_DIR,
    T_LINK,
    FileNotFound,
    OperationNotPermitted,
)

commands = {}

# Archives are decompressed into memory under these bounds, so a small
# compressed bomb cannot burn CPU or RAM while tar walks its members.
_MAX_TAR_BYTES = 64 * 1024 * 1024
_MAX_TAR_MEMBERS = 10000
# Extracted members keep their bytes (so a binary unpacked from an uploaded
# archive reads, hashes and runs as the uploaded file it is) up to these
# bounds; past them a member is created at its size with no stored bytes.
_MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MAX_KEPT_BYTES = 32 * 1024 * 1024


class _TooLarge(Exception):
    pass


def _open_bounded(raw: bytes) -> tarfile.TarFile | None:
    """Open a (possibly compressed) tar archive held in memory, decompressing
    at most _MAX_TAR_BYTES. Returns None when it is not a tar archive."""
    opener = None
    if raw.startswith(b"\x1f\x8b"):
        opener = gzip.open
    elif raw.startswith(b"BZh"):
        opener = bz2.open
    elif raw.startswith(b"\xfd7zXZ\x00"):
        opener = lzma.open
    data = raw
    if opener is not None:
        try:
            with opener(io.BytesIO(raw), "rb") as fh:
                data = fh.read(_MAX_TAR_BYTES + 1)
        except Exception:
            return None
    if len(data) > _MAX_TAR_BYTES:
        raise _TooLarge
    try:
        return tarfile.open(fileobj=io.BytesIO(data), mode="r:")
    except Exception:
        return None


class Command_tar(HoneyPotCommand):
    _log = Logger()

    def mkfullpath(self, path: str, f: tarfile.TarInfo) -> None:
        components, d = path.split("/"), []
        while len(components):
            d.append(components.pop(0))
            p = "/".join(d)
            if p and not self.fs.exists(p):
                self.fs.mkdir(
                    p,
                    self.user["uid"],
                    self.user["gid"],
                    4096,
                    f.mode,
                    f.mtime,
                )

    def call(self) -> None:
        if "--version" in self.args:
            self.write(
                "tar (GNU tar) 1.34\n"
                "Copyright (C) 2021 Free Software Foundation, Inc.\n"
                "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
                "This is free software: you are free to change and redistribute it.\n"
                "There is NO WARRANTY, to the extent permitted by law.\n\n"
                "Written by John Gilmore and Jay Fenlason.\n"
            )
            return
        if "--help" in self.args or "--usage" in self.args:
            self.write(
                "Usage: tar [OPTION...] [FILE]...\n"
                "GNU 'tar' saves many files together into a single tape or disk archive, and can\n"
                "restore individual files from the archive.\n\n"
                "Examples:\n"
                "  tar -cf archive.tar foo bar  # Create archive.tar from files foo and bar.\n"
                "  tar -tvf archive.tar         # List all files in archive.tar verbosely.\n"
                "  tar -xf archive.tar          # Extract all files from archive.tar.\n\n"
                " Main operation mode:\n\n"
                "  -A, --catenate, --concatenate   append tar files to an archive\n"
                "  -c, --create               create a new archive\n"
                "  -d, --diff, --compare      find differences between archive and file system\n"
                "      --delete               delete from the archive (not on mag tapes!)\n"
                "  -r, --append               append files to the end of an archive\n"
                "  -t, --list                 list the contents of an archive\n"
                "  -u, --update               only append files newer than copy in archive\n"
                "  -x, --extract, --get       extract files from an archive\n"
            )
            return
        modes = set()
        for i, arg in enumerate(self.args):
            if arg.startswith("--"):
                name = arg.partition("=")[0]
                if name in ("--create",):
                    modes.add("c")
                elif name in ("--list",):
                    modes.add("t")
                elif name in ("--extract", "--get"):
                    modes.add("x")
                elif name in ("--append", "--update", "--catenate", "--concatenate", "--diff", "--compare", "--delete"):
                    modes.add("r")
            elif arg.startswith("-") or i == 0:
                letters = arg[1:] if arg.startswith("-") else arg
                for flag in letters:
                    if flag in "fC":
                        break
                    if flag in "ctxrudA":
                        modes.add(flag)
        if not modes:
            self.errorWrite("tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\n")
            self.errorWrite("Try 'tar --help' or 'tar --usage' for more information.\n")
            self.exit_code = 2
            return
        if len(modes) > 1:
            self.errorWrite("tar: You may not specify more than one '-Acdtrux', '--delete' or  '--test-label' option\n")
            self.errorWrite("Try 'tar --help' or 'tar --usage' for more information.\n")
            self.exit_code = 2
            return
        if "c" in modes:
            self._create()
            return

        extract = False
        verbose = False
        use_gzip = False
        filename = None
        directory = None
        strip = 0

        # Support both clustered flags (`tar -xzf FILE`, `tar xzf FILE`) and
        # separated flags (`tar -x -z -f FILE`). In a cluster, each of f and
        # C takes the rest of the cluster or else the next argument, in order.
        i = 0
        while i < len(self.args):
            arg = self.args[i]
            if arg.startswith("--"):
                name, eq, value = arg.partition("=")
                if name in ("--extract", "--get"):
                    extract = True
                elif name == "--verbose":
                    verbose = True
                elif name in ("--gzip", "--gunzip", "--ungzip"):
                    use_gzip = True
                elif name in ("--file", "--directory", "--strip-components"):
                    if not eq:
                        if i + 1 >= len(self.args):
                            break
                        i += 1
                        value = self.args[i]
                    if name == "--file":
                        filename = value
                    elif name == "--directory":
                        directory = value
                    else:
                        try:
                            strip = max(int(value), 0)
                        except ValueError:
                            self.errorWrite(
                                f"tar: Invalid number of elements: '{value}'\n"
                            )
                            self.errorWrite(
                                "Try 'tar --help' or 'tar --usage' for more information.\n"
                            )
                            self.exit_code = 2
                            return
            elif arg.startswith("-") or i == 0:
                flags = arg[1:] if arg.startswith("-") else arg
                for pos, flag in enumerate(flags):
                    if flag == "x":
                        extract = True
                    elif flag == "v":
                        verbose = True
                    elif flag == "z":
                        use_gzip = True
                    elif flag in ("f", "C"):
                        if pos + 1 < len(flags):
                            value = flags[pos + 1 :]
                        elif i + 1 < len(self.args):
                            i += 1
                            value = self.args[i]
                        else:
                            break
                        if flag == "f":
                            filename = value
                        else:
                            directory = value
                        if pos + 1 < len(flags):
                            break
            elif filename is None:
                filename = arg
            i += 1

        if filename is None:
            filename = self.args[1]

        base = self.cwd
        if directory is not None:
            base = self.fs.resolve_path(directory, self.cwd)
            if not self.fs.isdir(base):
                self.errorWrite(
                    f"tar: {directory}: Cannot open: No such file or directory\n"
                )
                self.errorWrite("tar: Error is not recoverable: exiting now\n")
                self.exit_code = 2
                return

        path = self.fs.resolve_path(filename, self.cwd)
        if not path or not self.protocol.fs.exists(path):
            self.errorWrite(
                f"tar: {filename}: Cannot open: No such file or directory\n"
            )
            self.errorWrite("tar: Error is not recoverable: exiting now\n")
            self.errorWrite("tar: Child returned status 2\n")
            self.errorWrite("tar: Error exit delayed from previous errors\n")
            self.exit_code = 2
            return

        hpf = self.fs.getfile(path)
        t = None
        if hpf[A_REALFILE]:
            try:
                with open(hpf[A_REALFILE], "rb") as fh:
                    raw = fh.read(_MAX_TAR_BYTES + 1)
            except OSError:
                raw = b""
        else:
            try:
                raw = self.fs.file_contents(path)
            except (FileNotFound, IsADirectoryError):
                raw = b""
        try:
            if raw:
                t = _open_bounded(raw)
        except _TooLarge:
            self.errorWrite("tar: Error is not recoverable: exiting now\n")
            self.exit_code = 2
            return
        if t is None:
            self._report_bad_archive(use_gzip, len(raw) == 0)
            return

        had_error = False
        kept = 0
        try:
            for count, f in enumerate(t):
                if count >= _MAX_TAR_MEMBERS:
                    had_error = True
                    break
                parts = [c for c in f.name.split("/") if c and c != "."]
                if strip:
                    # GNU tar drops a member left with no name after
                    # stripping, and does not list it either.
                    parts = parts[strip:]
                    if not parts:
                        continue
                dest = self.fs.resolve_path("/".join(parts), base) if parts else ""
                if not extract:
                    self.write(self._long(f) if verbose else f"{f.name}\n")
                    continue
                if verbose:
                    self.write(f"{f.name}\n")
                if not len(dest):
                    continue
                if f.isdir():
                    try:
                        self.fs.mkdir(
                            dest,
                            self.user["uid"],
                            self.user["gid"],
                            4096,
                            f.mode,
                            f.mtime,
                        )
                    except (OperationNotPermitted, PermissionError):
                        self.errorWrite(
                            f"tar: {f.name}: Cannot mkdir: Operation not permitted\n"
                        )
                        had_error = True
                elif f.isfile():
                    try:
                        self.mkfullpath(posixpath.dirname(dest), f)
                        self.fs.mkfile(
                            dest,
                            self.user["uid"],
                            self.user["gid"],
                            f.size,
                            f.mode,
                            f.mtime,
                        )
                        if kept + f.size <= _MAX_KEPT_BYTES:
                            kept += self._store_member(t, f, dest)
                    except (OperationNotPermitted, PermissionError):
                        self.errorWrite(
                            f"tar: {f.name}: Cannot open: Operation not permitted\n"
                        )
                        had_error = True
                else:
                    self._log.info("tar: skipping [{name}]", name=f.name)
        finally:
            t.close()

        if had_error:
            self.errorWrite(
                "tar: Exiting with failure status due to previous errors\n"
            )
            self.exit_code = 2

    @staticmethod
    def _long(f: tarfile.TarInfo) -> str:
        """One line of `tar -tv`."""
        kind = "d" if f.isdir() else ("l" if f.issym() else ("h" if f.islnk() else "-"))
        perms = "".join(
            c if f.mode & (1 << (8 - i)) else "-" for i, c in enumerate("rwxrwxrwx")
        )
        owner = f"{f.uname or f.uid}/{f.gname or f.gid}"
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(f.mtime))
        name = f.name + ("/" if f.isdir() and not f.name.endswith("/") else "")
        if f.issym():
            name += f" -> {f.linkname}"
        elif f.islnk():
            name += f" link to {f.linkname}"
        return f"{kind}{perms} {owner} {f.size:>{max(19 - len(owner), 1)}} {stamp} {name}\n"

    def _create(self) -> None:
        """tar -c[zjJv]f ARCHIVE [-C DIR] PATH...: build a real archive of the
        emulated files, so it lists, extracts and hashes like one."""
        archive = None
        directory = self.cwd
        comp = ""
        verbose = False
        paths: list[str] = []
        args = list(self.args)
        i = 0
        while i < len(args):
            a = args[i]
            if a.startswith("--"):
                name, eq, value = a.partition("=")
                if name in ("--file", "--directory") and not eq and i + 1 < len(args):
                    i += 1
                    value = args[i]
                if name == "--file":
                    archive = value
                elif name == "--directory":
                    directory = self.fs.resolve_path(value, self.cwd)
                elif name in ("--gzip", "--gunzip"):
                    comp = "gz"
                elif name == "--bzip2":
                    comp = "bz2"
                elif name == "--xz":
                    comp = "xz"
                elif name == "--verbose":
                    verbose = True
            elif a.startswith("-") or i == 0:
                letters = a[1:] if a.startswith("-") else a
                for pos, flag in enumerate(letters):
                    if flag in "fC":
                        value = letters[pos + 1:] if pos + 1 < len(letters) else (args[i + 1] if i + 1 < len(args) else "")
                        if pos + 1 >= len(letters):
                            i += 1
                        if flag == "f":
                            archive = value
                        else:
                            directory = self.fs.resolve_path(value, self.cwd)
                        break
                    if flag == "z":
                        comp = "gz"
                    elif flag == "j":
                        comp = "bz2"
                    elif flag == "J":
                        comp = "xz"
                    elif flag == "v":
                        verbose = True
            else:
                paths.append(a)
            i += 1
        if not paths:
            self.errorWrite("tar: Cowardly refusing to create an empty archive\n")
            self.errorWrite("Try 'tar --help' or 'tar --usage' for more information.\n")
            self.exit_code = 2
            return
        buf = io.BytesIO()
        failed = False
        total = 0
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for p in paths:
                shown = p.lstrip("/") if p.startswith("/") else p
                if p.startswith("/"):
                    self.errorWrite("tar: Removing leading `/' from member names\n")
                full = self.fs.resolve_path(p, directory)
                if not self.fs.exists(full):
                    self.errorWrite(f"tar: {p}: Cannot stat: No such file or directory\n")
                    failed = True
                    continue
                stack = [(full, shown)]
                while stack and total <= _MAX_TAR_BYTES:
                    path, name = stack.pop(0)
                    node = self.fs.getfile(path, follow_symlinks=False)
                    if node is None:
                        continue
                    info = tarfile.TarInfo(name)
                    info.mode = int(node[A_MODE]) & 0o7777
                    info.mtime = int(node[A_CTIME])
                    info.uid, info.gid = int(node[A_UID]), int(node[A_GID])
                    info.uname = "root" if info.uid == 0 else str(info.uid)
                    info.gname = "root" if info.gid == 0 else str(info.gid)
                    if verbose:
                        self.write(name + ("/" if node[A_TYPE] == T_DIR else "") + "\n")
                    if node[A_TYPE] == T_DIR:
                        info.type = tarfile.DIRTYPE
                        tar.addfile(info)
                        for child in node[A_CONTENTS]:
                            if child[A_NAME] not in (".", ".."):
                                stack.append((posixpath.join(path, child[A_NAME]), f"{name.rstrip('/')}/{child[A_NAME]}"))
                    elif node[A_TYPE] == T_LINK:
                        info.type = tarfile.SYMTYPE
                        info.linkname = str(node[A_TARGET] or "")
                        tar.addfile(info)
                    else:
                        try:
                            data = self.fs.file_contents(path)
                        except Exception:
                            data = b""
                        data = data[: _MAX_MEMBER_BYTES]
                        total += len(data)
                        info.size = len(data)
                        tar.addfile(info, io.BytesIO(data))
        raw = buf.getvalue()
        if comp == "gz":
            raw = gzip.compress(raw)
        elif comp == "bz2":
            raw = bz2.compress(raw)
        elif comp == "xz":
            raw = lzma.compress(raw)
        if archive in (None, "-"):
            self.writeBytes(raw)
        else:
            dest = self.fs.resolve_path(archive, self.cwd)
            try:
                self.fs.mkfile(dest, self.user["uid"], self.user["gid"], len(raw), 0o100644)
            except (OperationNotPermitted, PermissionError, FileNotFound):
                self.errorWrite(f"tar: {archive}: Cannot open: No such file or directory\n")
                self.errorWrite("tar: Error is not recoverable: exiting now\n")
                self.exit_code = 2
                return
            node = self.fs.getfile(dest)
            if node is not None:
                node[A_CONTENTS] = raw
                node[A_SIZE] = len(raw)
                node[A_REALFILE] = None
        if failed:
            self.errorWrite("tar: Exiting with failure status due to previous errors\n")
            self.exit_code = 2

    def _store_member(self, t: tarfile.TarFile, f: tarfile.TarInfo, dest: str) -> int:
        """Give the extracted file at ``dest`` the member's bytes, if it is
        small enough. Returns the number of bytes kept."""
        if f.size > _MAX_MEMBER_BYTES:
            return 0
        node = self.fs.getfile(dest)
        if node is None:
            return 0
        try:
            fh = t.extractfile(f)
            data = fh.read(_MAX_MEMBER_BYTES + 1) if fh is not None else b""
        except Exception:
            return 0
        node[A_CONTENTS] = data
        node[A_SIZE] = len(data)
        node[A_REALFILE] = None
        return len(data)

    def _report_bad_archive(self, use_gzip: bool, is_empty: bool) -> None:
        """Match GNU tar 1.34 stderr and exit status 2 on bad/empty archives."""
        if use_gzip:
            if is_empty:
                self.errorWrite("\ngzip: stdin: unexpected end of file\n")
            else:
                self.errorWrite("\ngzip: stdin: not in gzip format\n")
            self.errorWrite("tar: Child returned status 1\n")
            self.errorWrite("tar: Error is not recoverable: exiting now\n")
        else:
            self.errorWrite("tar: This does not look like a tar archive\n")
            self.errorWrite(
                "tar: Exiting with failure status due to previous errors\n"
            )
        self.exit_code = 2


commands["/bin/tar"] = Command_tar
commands["tar"] = Command_tar
