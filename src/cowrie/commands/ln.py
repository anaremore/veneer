# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""
GNU coreutils 8.32 ln command.
"""

from __future__ import annotations

import copy
import getopt
import posixpath
import stat
import time
from typing import TYPE_CHECKING, Any

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

# Same per-session node cap fs.mkfile()/fs.mkdir() enforce via fs.newcount.
_MAX_NEW_NODES = 10000


class Command_ln(HoneyPotCommand):
    """Create hard links and symbolic links in the emulated filesystem."""

    def call(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(
                self.args,
                "sfnvTLPt:",
                [
                    "symbolic",
                    "force",
                    "no-dereference",
                    "verbose",
                    "no-target-directory",
                    "logical",
                    "physical",
                    "target-directory=",
                    "help",
                ],
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"ln: invalid option -- '{err.opt}'\n")
            self.errorWrite("Try 'ln --help' for more information.\n")
            self.exit_code = 1
            return

        symbolic = False
        force = False
        no_deref = False
        verbose = False
        no_target_dir = False
        target_dir: str | None = None

        for opt, val in optlist:
            if opt == "--help":
                self.write(
                    "Usage: ln [OPTION]... [-T] TARGET LINK_NAME\n"
                    "  or:  ln [OPTION]... TARGET\n"
                    "  or:  ln [OPTION]... TARGET... DIRECTORY\n"
                    "  or:  ln [OPTION]... -t DIRECTORY TARGET...\n"
                )
                return
            if opt in ("-s", "--symbolic"):
                symbolic = True
            elif opt in ("-f", "--force"):
                force = True
            elif opt in ("-n", "--no-dereference"):
                no_deref = True
            elif opt in ("-v", "--verbose"):
                verbose = True
            elif opt in ("-T", "--no-target-directory"):
                no_target_dir = True
            elif opt in ("-t", "--target-directory"):
                target_dir = val

        if not args:
            self.errorWrite("ln: missing file operand\n")
            self.errorWrite("Try 'ln --help' for more information.\n")
            self.exit_code = 1
            return

        if target_dir is not None:
            resolved_dir = self.fs.resolve_path(target_dir, self.cwd)
            if not self.fs.isdir(resolved_dir):
                self.errorWrite(f"ln: target '{target_dir}' is not a directory\n")
                self.exit_code = 1
                return
            for target in args:
                dest_display = posixpath.join(target_dir, posixpath.basename(target.rstrip("/")))
                self._create_link(target, dest_display, symbolic, force, verbose)
            return

        if len(args) == 1:
            target = args[0]
            dest_display = posixpath.basename(target.rstrip("/")) or target
            self._create_link(target, dest_display, symbolic, force, verbose)
            return

        if len(args) == 2:
            target, dest = args
            dest_path = self.fs.resolve_path(dest, self.cwd)
            dest_is_dir = False
            if not no_target_dir:
                if no_deref:
                    node = self.fs.getfile(dest_path, follow_symlinks=False)
                    dest_is_dir = node is not None and node[fs.A_TYPE] == fs.T_DIR
                else:
                    dest_is_dir = self.fs.isdir(dest_path)
            if dest_is_dir:
                dest = posixpath.join(dest, posixpath.basename(target.rstrip("/")))
            self._create_link(target, dest, symbolic, force, verbose)
            return

        # 3+ operands: last must be a directory
        dest_dir = args[-1]
        resolved_dir = self.fs.resolve_path(dest_dir, self.cwd)
        if not self.fs.isdir(resolved_dir):
            self.errorWrite(f"ln: target '{dest_dir}' is not a directory\n")
            self.exit_code = 1
            return
        for target in args[:-1]:
            dest_display = posixpath.join(dest_dir, posixpath.basename(target.rstrip("/")))
            self._create_link(target, dest_display, symbolic, force, verbose)

    def _create_link(
        self,
        target: str,
        dest_display: str,
        symbolic: bool,
        force: bool,
        verbose: bool,
    ) -> None:
        dest_path = self.fs.resolve_path(dest_display, self.cwd)
        parent_dir = posixpath.dirname(dest_path) or "/"
        link_name = posixpath.basename(dest_path)

        if not self.fs.isdir(parent_dir):
            kind = "symbolic link" if symbolic else "hard link"
            self.errorWrite(
                f"ln: failed to create {kind} '{dest_display}': No such file or directory\n"
            )
            self.exit_code = 1
            return

        existing = self.fs.getfile(dest_path, follow_symlinks=False)
        if existing is not None:
            if not force:
                kind = "symbolic link" if symbolic else "hard link"
                self.errorWrite(
                    f"ln: failed to create {kind} '{dest_display}': File exists\n"
                )
                self.exit_code = 1
                return
            if existing[fs.A_TYPE] == fs.T_DIR:
                self.errorWrite(
                    f"ln: '{dest_display}': cannot overwrite directory\n"
                )
                self.exit_code = 1
                return
            try:
                self.fs.remove(dest_path)
            except fs.OperationNotPermitted:
                kind = "symbolic link" if symbolic else "hard link"
                self.errorWrite(
                    f"ln: failed to create {kind} '{dest_display}': Operation not permitted\n"
                )
                self.exit_code = 1
                return
        elif self.fs.is_immutable(parent_dir, follow_symlinks=True):
            kind = "symbolic link" if symbolic else "hard link"
            self.errorWrite(
                f"ln: failed to create {kind} '{dest_display}': Operation not permitted\n"
            )
            self.exit_code = 1
            return

        if self.fs.newcount > _MAX_NEW_NODES:
            kind = "symbolic link" if symbolic else "hard link"
            self.errorWrite(
                f"ln: failed to create {kind} '{dest_display}': No space left on device\n"
            )
            self.exit_code = 1
            return

        if symbolic:
            if target.startswith("/"):
                stored_target = target
            else:
                resolved = posixpath.normpath(posixpath.join(parent_dir, target))
                stored_target = resolved.lstrip("/")
            node: fs.Node = [
                link_name,
                fs.T_LINK,
                self.user["uid"],
                self.user["gid"],
                len(target),
                stat.S_IFLNK | 0o777,
                time.time(),
                [],
                stored_target,
                None,
            ]
            self.fs.link_entry(node, parent_dir)
            self.fs.newcount += 1
            if verbose:
                self.write(f"'{dest_display}' -> '{target}'\n")
            return

        # Hard link
        src_path = self.fs.resolve_path(target, self.cwd)
        src_node = self.fs.getfile(src_path, follow_symlinks=True)
        if src_node is None:
            self.errorWrite(
                f"ln: failed to access '{target}': No such file or directory\n"
            )
            self.exit_code = 1
            return
        if src_node[fs.A_TYPE] == fs.T_DIR:
            self.errorWrite(f"ln: {target}: hard link not allowed for directory\n")
            self.exit_code = 1
            return
        new_node = fs._clone_node(src_node)
        new_node[fs.A_NAME] = link_name
        self.fs.mark_copy_origin(new_node, src_path)
        self.fs.link_entry(new_node, parent_dir)
        self.fs.newcount += 1
        if verbose:
            self.write(f"'{dest_display}' => '{target}'\n")


commands["ln"] = Command_ln
commands["/usr/bin/ln"] = Command_ln
commands["/bin/ln"] = Command_ln
