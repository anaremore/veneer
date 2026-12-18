# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""
e2fsprogs lsattr command (pairs with chattr).
"""

from __future__ import annotations

import getopt
import posixpath
from typing import TYPE_CHECKING, Any

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

_DEFAULT_ATTRS = "--------------e-------"


class Command_lsattr(HoneyPotCommand):
    """List file attributes on a Linux second extended file system."""

    def call(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(self.args, "RVadlvp")
        except getopt.GetoptError:
            self.errorWrite("Usage: lsattr [-RVadlpv] [files...]\n")
            self.exit_code = 1
            return

        show_all = False
        dirs_as_files = False
        recursive = False
        for opt, _ in optlist:
            if opt == "-a":
                show_all = True
            elif opt == "-d":
                dirs_as_files = True
            elif opt == "-R":
                recursive = True

        if not args:
            if dirs_as_files:
                self.write(f"{self.fs.format_attrs(self.cwd)} .\n")
                return
            self._list_dir(".", self.cwd, show_all, recursive)
            return

        for arg in args:
            path = self.fs.resolve_path(arg, self.cwd)
            node = self.fs.getfile(path, follow_symlinks=False)
            if node is None:
                self.errorWrite(
                    f"lsattr: No such file or directory while trying to stat {arg}\n"
                )
                self.exit_code = 1
                continue
            if node[fs.A_TYPE] == fs.T_DIR and not dirs_as_files:
                self._list_dir(arg, path, show_all, recursive)
            else:
                self.write(f"{self.fs.format_attrs(node)} {arg}\n")

    def _list_dir(
        self, display_dir: str, fs_dir: str, show_all: bool, recursive: bool
    ) -> None:
        try:
            entries = self.fs.get_path(fs_dir)
        except Exception:
            return
        subdirs: list[tuple[str, str]] = []
        for entry in sorted(entries, key=lambda e: e[fs.A_NAME]):
            name = entry[fs.A_NAME]
            if name in (".", ".."):
                continue
            if not show_all and name.startswith("."):
                continue
            if display_dir == ".":
                disp = f"./{name}"
            else:
                disp = posixpath.join(display_dir, name)
            self.write(f"{self.fs.format_attrs(entry)} {disp}\n")
            if recursive and entry[fs.A_TYPE] == fs.T_DIR:
                subdirs.append((disp, posixpath.join(fs_dir, name)))
        for disp, sub_fs in subdirs:
            self.write(f"\n{disp}:\n")
            self._list_dir(disp, sub_fs, show_all, recursive)


commands["lsattr"] = Command_lsattr
commands["/usr/bin/lsattr"] = Command_lsattr
commands["/bin/lsattr"] = Command_lsattr
