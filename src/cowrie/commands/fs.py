# SPDX-FileCopyrightText: 2009-2011 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause


"""
Filesystem related commands
"""

from __future__ import annotations

import copy
import getopt
import posixpath
import time
from typing import TYPE_CHECKING, Any

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

# The same cap fs.mkfile() and fs.mkdir() apply to nodes a session creates.
MAX_NEW_NODES = 10000


def _count_nodes(node: Any, limit: int) -> int:
    """Number of nodes in the tree under ``node``, counting it; stops early
    once the count passes ``limit``. Symlinks are not followed."""
    count = 0
    seen: set[int] = set()
    stack = [node]
    while stack:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        count += 1
        if count > limit:
            break
        if current[fs.A_TYPE] == fs.T_DIR and isinstance(current[fs.A_CONTENTS], (list, tuple)):
            stack.extend(current[fs.A_CONTENTS])
    return count


class Command_cd(HoneyPotCommand):
    """
    cd command
    """

    def call(self) -> None:
        environ = self.shell.environ
        args = [a for a in self.args if a not in ("-L", "-P", "-e", "-@")]
        if args[:1] == ["--"]:
            args = args[1:]
        if len(args) > 1:
            self.errorWrite(f"{self.shell.error_prefix()}cd: too many arguments\n")
            self.exit_code = 1
            return
        announce = False
        if not args:
            pname = environ.get("HOME")
            if pname is None:
                self.errorWrite(f"{self.shell.error_prefix()}cd: HOME not set\n")
                self.exit_code = 1
                return
        elif args[0] == "-":
            pname = environ.get("OLDPWD")
            if pname is None:
                self.errorWrite(f"{self.shell.error_prefix()}cd: OLDPWD not set\n")
                self.exit_code = 1
                return
            announce = True
        else:
            pname = args[0]
        if pname == "":
            # bash: "cd ''" stays where it is and succeeds.
            return
        newpath = ""
        try:
            newpath = self.fs.resolve_path(pname, self.cwd)
            inode = self.fs.getfile(newpath)
        except Exception:
            inode = None
        if inode is None or inode is False:
            self.errorWrite(
                f"{self.shell.error_prefix()}cd: {pname}: No such file or directory\n"
            )
            self.exit_code = 1
            return
        if inode[fs.A_TYPE] != fs.T_DIR:
            self.errorWrite(
                f"{self.shell.error_prefix()}cd: {pname}: Not a directory\n"
            )
            self.exit_code = 1
            return
        # cd is a builtin: it changes the running shell's directory, not this
        # command process's own, and keeps $PWD and $OLDPWD with it.
        environ["OLDPWD"] = self.shell.cwd
        environ["PWD"] = newpath
        self.shell.exported.update(("OLDPWD", "PWD"))
        self.shell.cwd = newpath
        if announce:
            self.write(newpath + "\n")


commands["cd"] = Command_cd


def _target_reason(command: HoneyPotCommand, dest: str) -> str:
    """Why the target of a multi-file cp or mv is no directory, as coreutils
    words it: a file is there, or nothing is."""
    path = command.fs.resolve_path(dest, command.cwd)
    return "Not a directory" if command.fs.exists(path) else "No such file or directory"


class Command_cp(HoneyPotCommand):
    """
    cp command
    """

    def call(self) -> None:
        if not len(self.args):
            self.errorWrite("cp: missing file operand\n")
            self.errorWrite("Try 'cp --help' for more information.\n")
            self.exit_code = 1
            return
        try:
            optlist, args = getopt.gnu_getopt(self.args, "-abdfiHlLPpRrsStTuvx")
        except getopt.GetoptError:
            self.errorWrite("Unrecognized option\n")
            self.exit_code = 1
            return
        recursive = False
        preserve = False
        for opt in optlist:
            if opt[0] in ("-r", "-a", "-R"):
                recursive = True
            if opt[0] in ("-a", "-p"):
                preserve = True

        def resolv(pname: str) -> str:
            rsv: str = self.fs.resolve_path(pname, self.cwd)
            return rsv

        if len(args) < 2:
            self.errorWrite(
                f"cp: missing destination file operand after '{self.args[0]}'\n"
            )
            self.errorWrite("Try 'cp --help' for more information.\n")
            self.exit_code = 1
            return
        sources, dest = args[:-1], args[-1]
        # Quoting reaches the command as an empty argument; there is no such
        # path, so there is nothing to resolve or index into.
        if not dest:
            self.errorWrite(
                f"cp: cannot create regular file '{dest}': No such file or directory\n"
            )
            self.exit_code = 1
            return
        if len(sources) > 1 and not self.fs.isdir(resolv(dest)):
            self.errorWrite(f"cp: target '{dest}': {_target_reason(self, dest)}\n")
            self.exit_code = 1
            return

        if dest[-1] == "/" and not self.fs.exists(resolv(dest)) and not recursive:
            self.errorWrite(
                f"cp: cannot create regular file '{dest}': Is a directory\n"
            )
            self.exit_code = 1
            return

        if self.fs.isdir(resolv(dest)):
            isdir = True
        else:
            isdir = False
            parent = posixpath.dirname(resolv(dest))
            if not self.fs.exists(parent):
                self.errorWrite(
                    "cp: cannot create regular file "
                    + f"'{dest}': No such file or directory\n"
                )
                self.exit_code = 1
                return

        for src in sources:
            if not self.fs.exists(resolv(src)):
                self.errorWrite(f"cp: cannot stat '{src}': No such file or directory\n")
                self.exit_code = 1
                continue
            if not recursive and self.fs.isdir(resolv(src)):
                self.errorWrite(f"cp: -r not specified; omitting directory '{src}'\n")
                self.exit_code = 1
                continue
            src_node = self.fs.getfile(resolv(src))
            if src_node is None:
                self.errorWrite(f"cp: cannot stat '{src}': No such file or directory\n")
                self.exit_code = 1
                continue
            if isdir:
                target = posixpath.join(resolv(dest), posixpath.basename(src))
            else:
                target = resolv(dest)
            src_path = resolv(src)
            if self.fs.isdir(src_path) and (
                target == src_path
                or target.startswith(src_path.rstrip("/") + "/")
                or (isdir and resolv(dest).startswith(src_path.rstrip("/") + "/"))
            ):
                self.errorWrite(
                    f"cp: cannot copy a directory, '{src}', into itself, "
                    f"'{target}'\n"
                )
                self.exit_code = 1
                continue
            budget = MAX_NEW_NODES - self.fs.newcount
            copied = _count_nodes(src_node, max(budget, 0))
            if copied > budget:
                self.errorWrite(f"cp: cannot create '{dest}': No space left on device\n")
                self.exit_code = 1
                continue
            s = fs._clone_node(src_node)
            if isdir:
                destdir = resolv(dest)
                outfile = posixpath.basename(src)
                dest_disp = posixpath.join(dest, outfile)
            else:
                destdir = posixpath.dirname(resolv(dest))
                outfile = posixpath.basename(dest.rstrip("/"))
                dest_disp = dest
            dest_full = posixpath.join(destdir, outfile)
            try:
                self.fs.check_write(dest_full, append=False)
            except fs.OperationNotPermitted:
                self.errorWrite(
                    f"cp: cannot create regular file '{dest_disp}': Operation not permitted\n"
                )
                self.exit_code = 1
                continue
            s[fs.A_NAME] = outfile
            if not preserve:
                # A copy is a new file: it gets the copier's ownership and
                # the current time, unless -p / -a keep the source's.
                _restamp(s, time.time(), self.user["uid"], self.user["gid"])
            self.fs.mark_copy_origin(s, src_path)
            self.fs.link_entry(s, destdir)
            self.fs.newcount += copied


def _restamp(node: list[Any], now: float, uid: int, gid: int) -> None:
    """Give a copied node (and, for a directory, everything in it) a fresh
    mtime and the copying user's ownership, as cp without -p does."""
    stack = [node]
    while stack:
        current = stack.pop()
        current[fs.A_CTIME] = now
        current[fs.A_UID] = uid
        current[fs.A_GID] = gid
        if current[fs.A_TYPE] == fs.T_DIR and isinstance(current[fs.A_CONTENTS], list):
            stack.extend(child for child in current[fs.A_CONTENTS] if isinstance(child, list))


commands["/bin/cp"] = Command_cp
commands["cp"] = Command_cp


class Command_mv(HoneyPotCommand):
    """
    mv command
    """

    def call(self) -> None:
        if not len(self.args):
            self.errorWrite("mv: missing file operand\n")
            self.errorWrite("Try 'mv --help' for more information.\n")
            self.exit_code = 1
            return

        try:
            _optlist, args = getopt.gnu_getopt(self.args, "-bfiStTuv")
        except getopt.GetoptError:
            self.errorWrite("Unrecognized option\n")
            self.exit_code = 1
            return

        def resolv(pname: str) -> str:
            rsv: str = self.fs.resolve_path(pname, self.cwd)
            return rsv

        if len(args) < 2:
            self.errorWrite(
                f"mv: missing destination file operand after '{self.args[0]}'\n"
            )
            self.errorWrite("Try 'mv --help' for more information.\n")
            self.exit_code = 1
            return
        sources, dest = args[:-1], args[-1]
        # Quoting reaches the command as an empty argument; there is no such
        # path, so there is nothing to resolve or index into.
        if not dest:
            self.errorWrite(
                f"mv: cannot move '{sources[0]}' to '{dest}': "
                "No such file or directory\n"
            )
            self.exit_code = 1
            return
        if len(sources) > 1 and not self.fs.isdir(resolv(dest)):
            self.errorWrite(f"mv: target '{dest}': {_target_reason(self, dest)}\n")
            self.exit_code = 1
            return

        if dest[-1] == "/" and not self.fs.exists(resolv(dest)) and len(sources) != 1:
            self.errorWrite(
                f"mv: cannot create regular file '{dest}': Is a directory\n"
            )
            self.exit_code = 1
            return

        if self.fs.isdir(resolv(dest)):
            isdir = True
        else:
            isdir = False
            parent = posixpath.dirname(resolv(dest))
            if not self.fs.exists(parent):
                self.errorWrite(
                    f"mv: cannot move '{sources[0]}' to '{dest}': "
                    "No such file or directory\n"
                )
                self.exit_code = 1
                return

        for src in sources:
            srcpath = resolv(src)
            if not self.fs.exists(srcpath):
                self.errorWrite(f"mv: cannot stat '{src}': No such file or directory\n")
                self.exit_code = 1
                continue
            if isdir:
                destpath = posixpath.join(resolv(dest), posixpath.basename(src))
                dest_disp = posixpath.join(dest, posixpath.basename(src))
            else:
                destpath = resolv(dest)
                dest_disp = dest
            try:
                self.fs.rename(srcpath, destpath)
            except fs.OperationNotPermitted:
                self.errorWrite(
                    f"mv: cannot move '{src}' to '{dest_disp}': Operation not permitted\n"
                )
                self.exit_code = 1
                continue


commands["/bin/mv"] = Command_mv
commands["mv"] = Command_mv


class Command_pwd(HoneyPotCommand):
    """
    pwd command
    """

    def call(self) -> None:
        self.write(self.cwd + "\n")


commands["/bin/pwd"] = Command_pwd
commands["pwd"] = Command_pwd


class Command_touch(HoneyPotCommand):
    """
    touch command
    """

    def call(self) -> None:
        if not len(self.args):
            self.errorWrite("touch: missing file operand\n")
            self.errorWrite("Try 'touch --help' for more information.\n")
            self.exit_code = 1
            return
        for f in self.args:
            pname = self.fs.resolve_path(f, self.cwd)
            if not self.fs.exists(posixpath.dirname(pname)):
                self.errorWrite(
                    f"touch: cannot touch '{f}': No such file or directory\n"
                )
                self.exit_code = 1
                continue
            if self.fs.exists(pname):
                now = time.time()
                try:
                    self.fs.utime(pname, now, now)
                except fs.OperationNotPermitted:
                    self.errorWrite(
                        f"touch: setting times of '{f}': Operation not permitted\n"
                    )
                    self.exit_code = 1
                continue
            # can't touch in special directories
            if any([pname.startswith(_p) for _p in fs.SPECIAL_PATHS]):
                self.errorWrite(f"touch: cannot touch '{f}': Permission denied\n")
                self.exit_code = 1
                continue

            try:
                self.fs.mkfile(pname, self.user["uid"], self.user["gid"], 0, 33188)
            except fs.OperationNotPermitted:
                self.errorWrite(f"touch: cannot touch '{f}': Operation not permitted\n")
                self.exit_code = 1


commands["/bin/touch"] = Command_touch
commands["touch"] = Command_touch
commands[">"] = Command_touch
