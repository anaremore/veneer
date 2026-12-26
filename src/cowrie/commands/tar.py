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

from twisted.logger import Logger

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import (
    A_CONTENTS,
    A_REALFILE,
    A_SIZE,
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
        if len(self.args) < 2:
            self.errorWrite("tar: You must specify one of the `-Acdtrux' options\n")
            self.errorWrite("Try `tar --help' or `tar --usage' for more information.\n")
            self.exit_code = 2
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
                if verbose:
                    self.write(f"{f.name}\n")
                if not extract or not len(dest):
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
