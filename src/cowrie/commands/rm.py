# SPDX-FileCopyrightText: 2009-2011 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import getopt
from typing import TYPE_CHECKING, Any

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


class Command_rm(HoneyPotCommand):
    """
    rm command
    """

    def help(self) -> None:
        self.write(
            """Usage: rm [OPTION]... [FILE]...
Remove (unlink) the FILE(s).

 -f, --force           ignore nonexistent files and arguments, never prompt
 -i                    prompt before every removal
 -I                    prompt once before removing more than three files, or
                         when removing recursively; less intrusive than -i,
                         while still giving protection against most mistakes
      --interactive[=WHEN]  prompt according to WHEN: never, once (-I), or
                         always (-i); without WHEN, prompt always
      --one-file-system  when removing a hierarchy recursively, skip any
                         directory that is on a file system different from
                         that of the corresponding command line argument
      --no-preserve-root  do not treat '/' specially
      --preserve-root   do not remove '/' (default)
 -r, -R, --recursive   remove directories and their contents recursively
 -d, --dir             remove empty directories
 -v, --verbose         explain what is being done
     --help     display this help and exit
     --version  output version information and exit

By default, rm does not remove directories.  Use the --recursive (-r or -R)
option to remove each listed directory, too, along with all of its contents.

To remove a file whose name starts with a '-', for example '-foo',
use one of these commands:
 rm -- -foo

 rm ./-foo

Note that if you use rm to remove a file, it might be possible to recover
some of its contents, given sufficient expertise and/or time.  For greater
assurance that the contents are truly unrecoverable, consider using shred.

GNU coreutils online help: <http://www.gnu.org/software/coreutils/>
Full documentation at: <http://www.gnu.org/software/coreutils/rm>
or available locally via: info '(coreutils) rm invocation'\n"""
        )

    def paramError(self) -> None:
        self.errorWrite("Try 'rm --help' for more information\n")
        self.exit_code = 1

    def call(self) -> None:
        recursive = False
        force = False
        verbose = False
        if not self.args:
            self.errorWrite("rm: missing operand\n")
            self.paramError()
            return

        try:
            optlist, args = getopt.gnu_getopt(
                self.args, "rTfvh", ["help", "recursive", "force", "verbose"]
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"rm: invalid option -- '{err.opt}'\n")
            self.paramError()
            self.exit()
            return

        for o, _a in optlist:
            if o in ("--recursive", "-r", "-R"):
                recursive = True
            elif o in ("--force", "-f"):
                force = True
            elif o in ("--verbose", "-v"):
                verbose = True
            elif o in ("--help", "-h"):
                self.help()
                return

        for f in args:
            pname = self.fs.resolve_path(f, self.cwd)
            node = self.fs.getfile(pname, follow_symlinks=False)
            if node is None:
                if not force:
                    self.errorWrite(
                        f"rm: cannot remove '{f}': No such file or directory\n"
                    )
                    self.exit_code = 1
                continue
            if node[fs.A_TYPE] == fs.T_DIR and not recursive:
                self.errorWrite(f"rm: cannot remove '{f}': Is a directory\n")
                self.exit_code = 1
                continue
            if node[fs.A_TYPE] == fs.T_DIR and recursive:
                if not self._remove_tree(f, pname, node, verbose):
                    continue
                continue
            try:
                self.fs.remove(pname)
            except fs.OperationNotPermitted:
                self.errorWrite(f"rm: cannot remove '{f}': Operation not permitted\n")
                self.exit_code = 1
                continue
            if verbose:
                self.write(f"removed '{node[fs.A_NAME]}'\n")

    def _remove_tree(
        self, display: str, pname: str, node: fs.Node, verbose: bool
    ) -> bool:
        """Recursively remove a directory tree, respecting chattr flags."""
        if self.fs.is_protected(node):
            self.errorWrite(
                f"rm: cannot remove '{display}': Operation not permitted\n"
            )
            self.exit_code = 1
            return False
        failed = False
        children = list(node[fs.A_CONTENTS])
        for child in children:
            cname = child[fs.A_NAME]
            if cname in (".", ".."):
                continue
            child_disp = f"{display.rstrip('/')}/{cname}"
            child_path = f"{pname.rstrip('/')}/{cname}"
            if child[fs.A_TYPE] == fs.T_DIR:
                if not self._remove_tree(child_disp, child_path, child, verbose):
                    failed = True
            else:
                try:
                    self.fs.remove(child_path)
                    if verbose:
                        self.write(f"removed '{cname}'\n")
                except fs.OperationNotPermitted:
                    self.errorWrite(
                        f"rm: cannot remove '{child_disp}': Operation not permitted\n"
                    )
                    self.exit_code = 1
                    failed = True
        if failed:
            return False
        try:
            self.fs.remove(pname)
        except fs.OperationNotPermitted:
            self.errorWrite(
                f"rm: cannot remove '{display}': Operation not permitted\n"
            )
            self.exit_code = 1
            return False
        if verbose:
            self.write(f"removed directory '{node[fs.A_NAME]}'\n")
        return True


commands["/bin/rm"] = Command_rm
commands["rm"] = Command_rm
